#   File:       logging.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Central logging configuration for all tools."""

from __future__ import annotations

import logging
from pathlib import Path

__all__ = ["get_logger", "setup_logging"]

LOG_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
DATE_FORMAT = "%Y-%m-%d %H:%M:%S"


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
        Suppress console output below ``WARNING``.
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
    root.addHandler(console)

    if log_file:
        path = Path(log_file)
        if path.parent and not path.parent.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(path, encoding="utf-8")
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(logging.Formatter(LOG_FORMAT, datefmt=DATE_FORMAT))
        root.addHandler(file_handler)

    root.setLevel(logging.DEBUG)
    return root


def get_logger(name: str) -> logging.Logger:
    """Return a child logger of the toolkit root logger."""
    if name.startswith("network_tools"):
        return logging.getLogger(name)
    return logging.getLogger(f"network_tools.{name}")

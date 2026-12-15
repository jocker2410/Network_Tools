#   File:       __init__.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Diagnostic modules, one per network domain.

Every module exposes a function that returns a tuple of a module specific
report and the common :class:`~network_tools.core.models.ToolResult` envelope.
"""

from __future__ import annotations

__all__ = [
    "arp",
    "discovery",
    "dns",
    "firewall",
    "http",
    "interfaces",
    "proxy",
    "subnet",
    "tcp",
    "tls",
]

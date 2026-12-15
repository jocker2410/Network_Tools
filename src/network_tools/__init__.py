#   File:       __init__.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Network Tools - a professional, vendor-agnostic network troubleshooting toolkit.

The package is structured in layers:

``core``
    Cross-cutting building blocks: exceptions, models, validation, configuration,
    logging, redaction and terminal rendering.
``modules``
    One module per diagnostic domain (TLS, HTTP, TCP, DNS, proxy, interfaces,
    ARP, discovery, firewall, subnet).
``diagnostics``
    Workflows that orchestrate several modules into an end-to-end diagnosis.
``reporting``
    Serialisation of results into JSON, CSV and HTML.

Every public entry point is reachable through the unified ``nettools`` CLI.
"""

from __future__ import annotations

__all__ = ["__version__", "author"]

__version__ = "0.2.0"
author = "jocker2410"

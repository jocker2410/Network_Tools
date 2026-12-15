#   File:       __main__.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Allow ``python -m network_tools`` to behave like the ``nettools`` console script."""

from __future__ import annotations

from network_tools.cli import main

if __name__ == "__main__":  # pragma: no cover - exercised through the console script
    main()

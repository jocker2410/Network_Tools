#   File:       exceptions.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Exception hierarchy used across the toolkit.

Every exception carries an ``exit_code`` so the CLI can translate a failure into
a meaningful process exit status instead of a generic traceback.
"""

from __future__ import annotations

__all__ = [
    "AuthorizationError",
    "ConfigurationError",
    "NetworkToolError",
    "OperationTimeoutError",
    "TargetUnreachableError",
    "ToolUnavailableError",
    "ValidationError",
]


class NetworkToolError(Exception):
    """Base class for every error raised by network_tools."""

    exit_code = 1


class ValidationError(NetworkToolError):
    """A user supplied value (host, port, URL, file) is invalid."""

    exit_code = 2


class ConfigurationError(NetworkToolError):
    """A configuration file is missing, malformed or semantically invalid."""

    exit_code = 2


class AuthorizationError(NetworkToolError):
    """The tool refuses to touch a target that was not explicitly authorised."""

    exit_code = 3


class ToolUnavailableError(NetworkToolError):
    """An optional dependency or external binary is not installed."""

    exit_code = 4


class TargetUnreachableError(NetworkToolError):
    """A target could not be reached at all."""

    exit_code = 5


class OperationTimeoutError(NetworkToolError):
    """An operation exceeded its configured timeout budget."""

    exit_code = 6

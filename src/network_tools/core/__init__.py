#   File:       __init__.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Core building blocks shared by every diagnostic module."""

from __future__ import annotations

from network_tools.core.config import (
    FirewallMatrix,
    FirewallRule,
    MonitorConfig,
    MonitorTarget,
    Thresholds,
    load_firewall_matrix,
    load_monitor_config,
)
from network_tools.core.exceptions import (
    AuthorizationError,
    ConfigurationError,
    NetworkToolError,
    OperationTimeoutError,
    TargetUnreachableError,
    ToolUnavailableError,
    ValidationError,
)
from network_tools.core.logging import get_logger, setup_logging
from network_tools.core.models import (
    CheckResult,
    Confidence,
    Severity,
    Status,
    TargetSpec,
    ToolResult,
)
from network_tools.core.output import Renderer
from network_tools.core.redaction import (
    REDACTED,
    redact_headers,
    redact_mapping,
    redact_sequence,
    redact_text,
    redact_url,
    redact_value,
)
from network_tools.core.validation import (
    ensure_authorised_targets,
    parse_targets_csv,
    validate_host,
    validate_port,
    validate_timeout,
    validate_url,
)

__all__ = [
    "REDACTED",
    "AuthorizationError",
    "CheckResult",
    "Confidence",
    "ConfigurationError",
    "FirewallMatrix",
    "FirewallRule",
    "MonitorConfig",
    "MonitorTarget",
    "NetworkToolError",
    "OperationTimeoutError",
    "Renderer",
    "Severity",
    "Status",
    "TargetSpec",
    "TargetUnreachableError",
    "Thresholds",
    "ToolResult",
    "ToolUnavailableError",
    "ValidationError",
    "ensure_authorised_targets",
    "get_logger",
    "load_firewall_matrix",
    "load_monitor_config",
    "parse_targets_csv",
    "redact_headers",
    "redact_mapping",
    "redact_sequence",
    "redact_text",
    "redact_url",
    "redact_value",
    "setup_logging",
    "validate_host",
    "validate_port",
    "validate_timeout",
    "validate_url",
]

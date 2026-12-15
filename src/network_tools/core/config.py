#   File:       config.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Configuration handling: thresholds, firewall matrices and monitor targets.

Configuration files are read from YAML or JSON. Every value is validated while
loading, so a malformed matrix is reported as a configuration error instead of
producing misleading measurement results later on.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from network_tools.core.exceptions import ConfigurationError
from network_tools.core.validation import validate_host, validate_port, validate_timeout

__all__ = [
    "FirewallMatrix",
    "FirewallRule",
    "MonitorConfig",
    "MonitorTarget",
    "Thresholds",
    "load_firewall_matrix",
    "load_monitor_config",
]


@dataclass(slots=True)
class Thresholds:
    """Warning and critical thresholds shared by several modules."""

    warn_days: int = 30
    critical_days: int = 7
    warn_latency_ms: float = 200.0
    critical_latency_ms: float = 1000.0

    def __post_init__(self) -> None:
        """Validate the threshold combination."""
        if self.warn_days < 0 or self.critical_days < 0:
            raise ConfigurationError("Certificate thresholds must not be negative.")
        if self.critical_days > self.warn_days:
            raise ConfigurationError("critical_days must be smaller than or equal to warn_days.")

    @classmethod
    def from_env(cls, **overrides: Any) -> Thresholds:
        """Build thresholds from environment variables and keyword overrides.

        Recognised environment variables: ``NETTOOLS_WARN_DAYS``,
        ``NETTOOLS_CRITICAL_DAYS``, ``NETTOOLS_WARN_LATENCY_MS`` and
        ``NETTOOLS_CRITICAL_LATENCY_MS``.
        """
        values: dict[str, Any] = {}
        env_map = {
            "warn_days": "NETTOOLS_WARN_DAYS",
            "critical_days": "NETTOOLS_CRITICAL_DAYS",
            "warn_latency_ms": "NETTOOLS_WARN_LATENCY_MS",
            "critical_latency_ms": "NETTOOLS_CRITICAL_LATENCY_MS",
        }
        for key, env_name in env_map.items():
            raw = os.environ.get(env_name)
            if raw is None:
                continue
            try:
                values[key] = int(raw) if key.endswith("_days") else float(raw)
            except ValueError as exc:
                raise ConfigurationError(
                    f"Environment variable {env_name}='{raw}' is not a number."
                ) from exc
        values.update({key: value for key, value in overrides.items() if value is not None})
        return cls(**values)

    def with_overrides(self, **overrides: Any) -> Thresholds:
        """Return a copy with the given non-``None`` values replaced."""
        return replace(
            self, **{key: value for key, value in overrides.items() if value is not None}
        )


@dataclass(slots=True)
class FirewallRule:
    """One row of a firewall release matrix."""

    name: str
    host: str
    port: int
    protocol: str = "tcp"
    expected: str = "allow"
    confirmed: bool = False
    """Set to ``True`` when the block was already confirmed by an authoritative
    source, for example by the firewall logs or by a measurement from a second
    network zone. Only then does a closed or filtered port count as a
    successfully enforced block."""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON serialisable representation."""
        return {
            "name": self.name,
            "host": self.host,
            "port": self.port,
            "protocol": self.protocol,
            "expected": self.expected,
            "confirmed": self.confirmed,
        }


@dataclass(slots=True)
class FirewallMatrix:
    """A complete firewall verification matrix."""

    project: str
    rules: list[FirewallRule] = field(default_factory=list)
    source: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON serialisable representation."""
        return {
            "project": self.project,
            "source": self.source,
            "rules": [rule.to_dict() for rule in self.rules],
        }


@dataclass(slots=True)
class MonitorTarget:
    """A monitored service."""

    name: str
    host: str
    port: int
    protocol: str = "tcp"
    expected: str = "open"
    interval: float | None = None
    timeout: float | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON serialisable representation."""
        return {
            "name": self.name,
            "host": self.host,
            "port": self.port,
            "protocol": self.protocol,
            "expected": self.expected,
            "interval": self.interval,
            "timeout": self.timeout,
        }


@dataclass(slots=True)
class MonitorConfig:
    """Configuration of the service availability monitor."""

    targets: list[MonitorTarget] = field(default_factory=list)
    interval: float = 60.0
    timeout: float = 5.0
    webhook: str | None = None
    state_file: str = "monitor_state.json"
    source: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON serialisable representation."""
        return {
            "source": self.source,
            "interval": self.interval,
            "timeout": self.timeout,
            "webhook": self.webhook,
            "state_file": self.state_file,
            "targets": [target.to_dict() for target in self.targets],
        }


def _load_document(path: str | Path) -> dict[str, Any]:
    """Load a YAML or JSON document and return it as a dictionary."""
    file_path = Path(path)
    if not file_path.is_file():
        raise ConfigurationError(f"Configuration file '{file_path}' does not exist.")
    text = file_path.read_text(encoding="utf-8")
    if not text.strip():
        raise ConfigurationError(f"Configuration file '{file_path}' is empty.")
    try:
        if file_path.suffix.lower() in (".json",):
            document = json.loads(text)
        else:
            import yaml

            document = yaml.safe_load(text)
    except ImportError as exc:  # pragma: no cover - PyYAML is a hard dependency
        raise ConfigurationError("PyYAML is required to read YAML configuration files.") from exc
    except (json.JSONDecodeError, ValueError) as exc:
        raise ConfigurationError(f"'{file_path}' is not valid JSON/YAML: {exc}") from exc
    if not isinstance(document, dict):
        raise ConfigurationError(f"'{file_path}' must contain a mapping at the top level.")
    return document


def load_firewall_matrix(path: str | Path) -> FirewallMatrix:
    """Load and validate a firewall verification matrix."""
    document = _load_document(path)
    project = str(document.get("project") or "Firewall change verification")
    raw_targets = document.get("targets")
    if not isinstance(raw_targets, list) or not raw_targets:
        raise ConfigurationError(f"'{path}' must contain a non-empty 'targets' list.")
    rules: list[FirewallRule] = []
    for number, entry in enumerate(raw_targets, start=1):
        if not isinstance(entry, dict):
            raise ConfigurationError(f"Target #{number} in '{path}' must be a mapping.")
        if "host" not in entry:
            raise ConfigurationError(f"Target #{number} in '{path}' is missing 'host'.")
        protocol = str(entry.get("protocol", "tcp")).lower()
        if protocol not in ("tcp", "udp"):
            raise ConfigurationError(
                f"Target #{number} in '{path}' has an unsupported protocol '{protocol}'."
            )
        expected = str(entry.get("expected", "allow")).lower()
        if expected not in ("allow", "deny"):
            raise ConfigurationError(
                f"Target #{number} in '{path}' has an invalid expectation '{expected}'."
            )
        try:
            host = validate_host(str(entry["host"]))
            port = validate_port(entry["port"]) if entry.get("port") is not None else None
        except Exception as exc:  # ValidationError and friends
            raise ConfigurationError(f"Target #{number} in '{path}' is invalid: {exc}") from exc
        if port is None:
            raise ConfigurationError(f"Target #{number} in '{path}' is missing 'port'.")
        rules.append(
            FirewallRule(
                name=str(entry.get("name") or f"{host}:{port}"),
                host=host,
                port=port,
                protocol=protocol,
                expected=expected,
                confirmed=bool(entry.get("confirmed", False)),
            )
        )
    return FirewallMatrix(project=project, rules=rules, source=str(path))


def load_monitor_config(path: str | Path) -> MonitorConfig:
    """Load and validate a monitor target configuration."""
    document = _load_document(path)
    raw_targets = document.get("targets")
    if not isinstance(raw_targets, list) or not raw_targets:
        raise ConfigurationError(f"'{path}' must contain a non-empty 'targets' list.")
    interval = document.get("interval", 60.0)
    timeout = document.get("timeout", 5.0)
    try:
        interval = validate_timeout(interval)
        timeout = validate_timeout(timeout)
    except Exception as exc:
        raise ConfigurationError(
            f"'{path}' contains an invalid interval or timeout: {exc}"
        ) from exc
    targets: list[MonitorTarget] = []
    for number, entry in enumerate(raw_targets, start=1):
        if not isinstance(entry, dict):
            raise ConfigurationError(f"Target #{number} in '{path}' must be a mapping.")
        if "host" not in entry:
            raise ConfigurationError(f"Target #{number} in '{path}' is missing 'host'.")
        try:
            host = validate_host(str(entry["host"]))
            port = validate_port(entry["port"])
        except Exception as exc:
            raise ConfigurationError(f"Target #{number} in '{path}' is invalid: {exc}") from exc
        targets.append(
            MonitorTarget(
                name=str(entry.get("name") or f"{host}:{port}"),
                host=host,
                port=port,
                protocol=str(entry.get("protocol", "tcp")).lower(),
                expected=str(entry.get("expected", "open")).lower(),
                interval=entry.get("interval"),
                timeout=entry.get("timeout"),
            )
        )
    return MonitorConfig(
        targets=targets,
        interval=interval,
        timeout=timeout,
        webhook=document.get("webhook"),
        state_file=str(document.get("state_file", "monitor_state.json")),
        source=str(path),
    )

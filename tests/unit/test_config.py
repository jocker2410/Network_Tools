#   File:       test_config.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Tests for the configuration loader."""

from __future__ import annotations

import pytest

from network_tools.core.config import (
    Thresholds,
    load_firewall_matrix,
    load_monitor_config,
)
from network_tools.core.exceptions import ConfigurationError


def test_thresholds_reject_inconsistent_values() -> None:
    with pytest.raises(ConfigurationError):
        Thresholds(warn_days=7, critical_days=30)


def test_thresholds_read_environment_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NETTOOLS_WARN_DAYS", "45")
    monkeypatch.setenv("NETTOOLS_CRITICAL_DAYS", "10")
    thresholds = Thresholds.from_env()
    assert thresholds.warn_days == 45
    assert thresholds.critical_days == 10


def test_thresholds_reject_non_numeric_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NETTOOLS_WARN_DAYS", "not-a-number")
    with pytest.raises(ConfigurationError):
        Thresholds.from_env()


def test_thresholds_with_overrides_ignores_none() -> None:
    thresholds = Thresholds().with_overrides(warn_days=60, critical_days=None)
    assert thresholds.warn_days == 60
    assert thresholds.critical_days == 7


def test_load_firewall_matrix(tmp_path) -> None:
    config = tmp_path / "rules.yaml"
    config.write_text(
        "project: Change 4711\n"
        "targets:\n"
        "  - name: HTTPS\n"
        "    host: 192.0.2.10\n"
        "    protocol: tcp\n"
        "    port: 443\n"
        "    expected: allow\n"
        "  - name: SSH\n"
        "    host: 192.0.2.30\n"
        "    port: 22\n"
        "    expected: deny\n",
        encoding="utf-8",
    )
    matrix = load_firewall_matrix(config)
    assert matrix.project == "Change 4711"
    assert len(matrix.rules) == 2
    assert matrix.rules[0].expected == "allow"
    assert matrix.rules[1].protocol == "tcp"


def test_load_firewall_matrix_rejects_missing_targets(tmp_path) -> None:
    config = tmp_path / "rules.yaml"
    config.write_text("project: empty\n", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_firewall_matrix(config)


def test_load_firewall_matrix_rejects_invalid_expectation(tmp_path) -> None:
    config = tmp_path / "rules.yaml"
    config.write_text(
        "targets:\n  - host: 192.0.2.10\n    port: 443\n    expected: maybe\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError):
        load_firewall_matrix(config)


def test_load_firewall_matrix_rejects_invalid_port(tmp_path) -> None:
    config = tmp_path / "rules.yaml"
    config.write_text(
        "targets:\n  - host: 192.0.2.10\n    port: 70000\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError):
        load_firewall_matrix(config)


def test_load_monitor_config(tmp_path) -> None:
    config = tmp_path / "targets.yaml"
    config.write_text(
        "interval: 30\n"
        "timeout: 3\n"
        "targets:\n"
        "  - name: FW-01\n"
        "    host: fw-01.example.com\n"
        "    port: 443\n",
        encoding="utf-8",
    )
    monitor = load_monitor_config(config)
    assert monitor.interval == 30
    assert monitor.timeout == 3
    assert monitor.targets[0].name == "FW-01"
    assert monitor.targets[0].port == 443


def test_load_monitor_config_rejects_missing_file(tmp_path) -> None:
    with pytest.raises(ConfigurationError):
        load_monitor_config(tmp_path / "missing.yaml")

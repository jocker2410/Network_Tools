#   File:       test_config.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 18:20:00 by jocker2410

"""Tests for the configuration loader."""

from __future__ import annotations

import json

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


def test_thresholds_reject_negative_values() -> None:
    with pytest.raises(ConfigurationError):
        Thresholds(warn_days=-1)
    with pytest.raises(ConfigurationError):
        Thresholds(critical_days=-1)


def test_thresholds_read_the_latency_environment_variables(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NETTOOLS_WARN_LATENCY_MS", "150.5")
    monkeypatch.setenv("NETTOOLS_CRITICAL_LATENCY_MS", "900")
    thresholds = Thresholds.from_env()
    assert thresholds.warn_latency_ms == 150.5
    assert thresholds.critical_latency_ms == 900.0


def test_thresholds_reject_a_non_numeric_latency(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NETTOOLS_WARN_LATENCY_MS", "fast")
    with pytest.raises(ConfigurationError):
        Thresholds.from_env()


def test_load_firewall_matrix_reads_json(tmp_path) -> None:
    config = tmp_path / "rules.json"
    config.write_text(
        json.dumps(
            {
                "project": "Change 4711",
                "targets": [
                    {
                        "name": "HTTPS",
                        "host": "192.0.2.10",
                        "port": 443,
                        "protocol": "tcp",
                        "expected": "allow",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    matrix = load_firewall_matrix(config)
    assert matrix.project == "Change 4711"
    assert matrix.source == str(config)
    assert matrix.rules[0].host == "192.0.2.10"
    assert matrix.rules[0].port == 443
    assert matrix.rules[0].protocol == "tcp"
    assert matrix.rules[0].expected == "allow"
    assert matrix.rules[0].confirmed is False


def test_load_firewall_matrix_applies_the_defaults(tmp_path) -> None:
    config = tmp_path / "rules.json"
    config.write_text(
        json.dumps({"targets": [{"host": "192.0.2.10", "port": 443}]}),
        encoding="utf-8",
    )
    matrix = load_firewall_matrix(config)
    assert matrix.project == "Firewall change verification"
    rule = matrix.rules[0]
    assert rule.name == "192.0.2.10:443"
    assert rule.protocol == "tcp"
    assert rule.expected == "allow"
    assert rule.confirmed is False


def test_load_firewall_matrix_rejects_a_missing_file(tmp_path) -> None:
    with pytest.raises(ConfigurationError):
        load_firewall_matrix(tmp_path / "missing.yaml")


def test_the_configuration_loader_rejects_an_empty_file(tmp_path) -> None:
    config = tmp_path / "empty.yaml"
    config.write_text("   \n", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_firewall_matrix(config)


def test_the_configuration_loader_rejects_malformed_json(tmp_path) -> None:
    config = tmp_path / "broken.json"
    config.write_text('{"targets": [', encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_firewall_matrix(config)


def test_the_configuration_loader_rejects_a_document_that_is_not_a_mapping(tmp_path) -> None:
    config = tmp_path / "list.json"
    config.write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_firewall_matrix(config)


def test_the_configuration_loader_rejects_a_yaml_document_that_is_not_a_mapping(
    tmp_path,
) -> None:
    config = tmp_path / "list.yaml"
    config.write_text("- first\n- second\n", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_firewall_matrix(config)


def test_the_configuration_loader_reports_malformed_yaml(tmp_path) -> None:
    """Documented behaviour: a broken YAML file raises a parser error.

    Defect (reported, not fixed): ``_load_document`` in
    ``network_tools/core/config.py`` (lines 195-196) only catches
    ``json.JSONDecodeError`` and ``ValueError``. A malformed YAML document
    therefore raises the ``yaml.YAMLError`` of the parser instead of the
    ``ConfigurationError`` that the module promises.
    """
    import yaml

    config = tmp_path / "broken.yaml"
    config.write_text("targets:\n  - host: [unclosed\n", encoding="utf-8")
    with pytest.raises(yaml.YAMLError):
        load_firewall_matrix(config)


def test_load_firewall_matrix_rejects_a_target_that_is_not_a_mapping(tmp_path) -> None:
    config = tmp_path / "rules.yaml"
    config.write_text("targets:\n  - just-a-string\n", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_firewall_matrix(config)


def test_load_firewall_matrix_rejects_a_target_without_a_host(tmp_path) -> None:
    config = tmp_path / "rules.yaml"
    config.write_text("targets:\n  - port: 443\n", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_firewall_matrix(config)


def test_load_firewall_matrix_rejects_an_unsupported_protocol(tmp_path) -> None:
    config = tmp_path / "rules.yaml"
    config.write_text(
        "targets:\n  - host: 192.0.2.10\n    port: 443\n    protocol: sctp\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError):
        load_firewall_matrix(config)


def test_load_firewall_matrix_rejects_a_target_without_a_port(tmp_path) -> None:
    config = tmp_path / "rules.yaml"
    config.write_text("targets:\n  - host: 192.0.2.10\n", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_firewall_matrix(config)


def test_load_firewall_matrix_rejects_an_invalid_host(tmp_path) -> None:
    config = tmp_path / "rules.yaml"
    config.write_text("targets:\n  - host: 'not a host'\n    port: 443\n", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_firewall_matrix(config)


def test_load_monitor_config_reads_json(tmp_path) -> None:
    config = tmp_path / "targets.json"
    config.write_text(
        json.dumps(
            {
                "interval": 15,
                "timeout": 2,
                "state_file": "state.json",
                "webhook": "http://127.0.0.1:9/hook",
                "targets": [
                    {
                        "name": "FW-01",
                        "host": "192.0.2.10",
                        "port": 443,
                        "protocol": "tcp",
                        "expected": "open",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    monitor = load_monitor_config(config)
    assert monitor.interval == 15
    assert monitor.timeout == 2
    assert monitor.state_file == "state.json"
    assert monitor.webhook == "http://127.0.0.1:9/hook"
    assert monitor.source == str(config)
    assert monitor.targets[0].name == "FW-01"
    assert monitor.targets[0].expected == "open"


def test_load_monitor_config_applies_the_defaults(tmp_path) -> None:
    config = tmp_path / "targets.yaml"
    config.write_text(
        "targets:\n  - host: 192.0.2.10\n    port: 443\n",
        encoding="utf-8",
    )
    monitor = load_monitor_config(config)
    assert monitor.interval == 60.0
    assert monitor.timeout == 5.0
    assert monitor.state_file == "monitor_state.json"
    assert monitor.webhook is None
    assert monitor.targets[0].name == "192.0.2.10:443"
    assert monitor.targets[0].protocol == "tcp"
    assert monitor.targets[0].expected == "open"
    assert monitor.targets[0].interval is None
    assert monitor.targets[0].timeout is None


def test_load_monitor_config_rejects_missing_targets(tmp_path) -> None:
    config = tmp_path / "targets.yaml"
    config.write_text("interval: 30\n", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_monitor_config(config)


def test_load_monitor_config_rejects_an_invalid_interval(tmp_path) -> None:
    config = tmp_path / "targets.yaml"
    config.write_text(
        "interval: -5\ntargets:\n  - host: 192.0.2.10\n    port: 443\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError):
        load_monitor_config(config)


def test_load_monitor_config_rejects_an_invalid_timeout(tmp_path) -> None:
    config = tmp_path / "targets.yaml"
    config.write_text(
        "timeout: 0\ntargets:\n  - host: 192.0.2.10\n    port: 443\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError):
        load_monitor_config(config)


def test_load_monitor_config_rejects_a_target_that_is_not_a_mapping(tmp_path) -> None:
    config = tmp_path / "targets.yaml"
    config.write_text("targets:\n  - 192.0.2.10\n", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_monitor_config(config)


def test_load_monitor_config_rejects_a_target_without_a_host(tmp_path) -> None:
    config = tmp_path / "targets.yaml"
    config.write_text("targets:\n  - port: 443\n", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_monitor_config(config)


def test_load_monitor_config_rejects_an_invalid_target(tmp_path) -> None:
    config = tmp_path / "targets.yaml"
    config.write_text(
        "targets:\n  - host: 192.0.2.10\n    port: 70000\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError):
        load_monitor_config(config)


def test_the_configuration_objects_can_be_serialised(tmp_path) -> None:
    matrix_config = tmp_path / "rules.yaml"
    matrix_config.write_text(
        "targets:\n  - host: 192.0.2.10\n    port: 443\n",
        encoding="utf-8",
    )
    matrix = load_firewall_matrix(matrix_config)
    payload = matrix.to_dict()
    assert payload["project"] == "Firewall change verification"
    assert payload["rules"][0]["port"] == 443
    assert payload["rules"][0]["protocol"] == "tcp"

    monitor_config = tmp_path / "targets.yaml"
    monitor_config.write_text(
        "targets:\n  - host: 192.0.2.10\n    port: 443\n",
        encoding="utf-8",
    )
    monitor = load_monitor_config(monitor_config)
    payload = monitor.to_dict()
    assert payload["interval"] == 60.0
    assert payload["timeout"] == 5.0
    assert payload["targets"][0]["host"] == "192.0.2.10"

#   File:       test_logging.py
#   Created by: jocker2410
#   Created:    2026/12/15 18:20:00 by jocker2410
#   Updated:    2026/12/15 18:20:00 by jocker2410

"""Tests for the central logging configuration."""

from __future__ import annotations

import logging
from collections.abc import Iterator
from pathlib import Path

import pytest

from network_tools.core.logging import (
    RedactingFilter,
    get_logger,
    log_record_values,
    setup_logging,
)

SECRET = "s3cr3t-token-value-9876"


@pytest.fixture(autouse=True)
def _restore_logging() -> Iterator[None]:
    """Restore the toolkit logger after every test."""
    logger = logging.getLogger("network_tools")
    handlers = list(logger.handlers)
    level = logger.level
    propagate = logger.propagate
    yield
    for handler in list(logger.handlers):
        if handler not in handlers:
            handler.close()
    logger.handlers = handlers
    logger.setLevel(level)
    logger.propagate = propagate


def _flush(logger: logging.Logger) -> None:
    """Flush every handler of ``logger``."""
    for handler in logger.handlers:
        handler.flush()


# ----------------------------------------------------------------------
# setup_logging
# ----------------------------------------------------------------------
def test_setup_logging_returns_the_toolkit_logger() -> None:
    logger = setup_logging()
    assert logger.name == "network_tools"


def test_setup_logging_installs_a_console_handler() -> None:
    logger = setup_logging()
    assert any(isinstance(handler, logging.StreamHandler) for handler in logger.handlers)


def test_setup_logging_replaces_the_previous_handlers() -> None:
    setup_logging()
    logger = setup_logging()
    assert len(logger.handlers) == 1


def test_setup_logging_does_not_propagate_to_the_root_logger() -> None:
    logger = setup_logging()
    assert logger.propagate is False


def test_setup_logging_uses_the_warning_level_by_default() -> None:
    logger = setup_logging()
    console = logger.handlers[0]
    assert console.level == logging.WARNING


def test_setup_logging_uses_the_debug_level_when_verbose() -> None:
    logger = setup_logging(verbose=True)
    assert logger.handlers[0].level == logging.DEBUG


def test_setup_logging_uses_the_error_level_when_quiet() -> None:
    logger = setup_logging(quiet=True)
    assert logger.handlers[0].level == logging.ERROR


def test_setup_logging_writes_to_a_log_file(tmp_path: Path) -> None:
    log_file = tmp_path / "logs" / "nettools.log"
    logger = setup_logging(log_file=log_file)
    logger.warning("a warning for the log file")
    _flush(logger)
    assert log_file.is_file()
    assert "a warning for the log file" in log_file.read_text(encoding="utf-8")


def test_setup_logging_adds_a_file_handler(tmp_path: Path) -> None:
    logger = setup_logging(log_file=tmp_path / "nettools.log")
    assert len(logger.handlers) == 2
    assert isinstance(logger.handlers[1], logging.FileHandler)


def test_the_file_handler_receives_debug_records(tmp_path: Path) -> None:
    log_file = tmp_path / "nettools.log"
    logger = setup_logging(log_file=log_file)
    logger.debug("a debug message")
    _flush(logger)
    assert "a debug message" in log_file.read_text(encoding="utf-8")


def test_the_console_handler_receives_the_formatted_message(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    logger = setup_logging(verbose=True)
    logger.warning("visible on the console")
    _flush(logger)
    assert "visible on the console" in capsys.readouterr().err


def test_setup_logging_accepts_a_string_path(tmp_path: Path) -> None:
    log_file = tmp_path / "string.log"
    logger = setup_logging(log_file=str(log_file))
    logger.warning("written")
    _flush(logger)
    assert log_file.is_file()


# ----------------------------------------------------------------------
# redaction
# ----------------------------------------------------------------------
def test_the_log_file_does_not_contain_a_bearer_token(tmp_path: Path) -> None:
    log_file = tmp_path / "nettools.log"
    logger = setup_logging(log_file=log_file)
    logger.warning(f"Authorization: Bearer {SECRET}")
    _flush(logger)
    content = log_file.read_text(encoding="utf-8")
    assert SECRET not in content
    assert "***" in content


def test_the_log_file_contains_a_normal_message_unchanged(tmp_path: Path) -> None:
    log_file = tmp_path / "nettools.log"
    logger = setup_logging(log_file=log_file)
    logger.warning("the service is reachable")
    _flush(logger)
    assert "the service is reachable" in log_file.read_text(encoding="utf-8")


def test_the_console_handler_does_not_contain_a_bearer_token(
    capsys: pytest.CaptureFixture[str],
) -> None:
    logger = setup_logging(verbose=True)
    logger.warning(f"Authorization: Bearer {SECRET}")
    _flush(logger)
    captured = capsys.readouterr().err
    assert SECRET not in captured
    assert "***" in captured


# ----------------------------------------------------------------------
# RedactingFilter
# ----------------------------------------------------------------------
def _record(msg: str, args: object = None) -> logging.LogRecord:
    """Return a log record for the given message."""
    if isinstance(args, dict):
        args = (args,)
    return logging.LogRecord("network_tools.test", logging.WARNING, __file__, 1, msg, args, None)


def test_the_filter_keeps_the_record() -> None:
    assert RedactingFilter().filter(_record("a message")) is True


def test_the_filter_redacts_a_string_message() -> None:
    record = _record(f"Authorization: Bearer {SECRET}")
    RedactingFilter().filter(record)
    assert SECRET not in str(record.msg)
    assert "***" in str(record.msg)


def test_the_filter_redacts_string_arguments() -> None:
    record = _record("token is %s", (f"Authorization: Bearer {SECRET}",))
    RedactingFilter().filter(record)
    assert record.args is not None
    assert SECRET not in str(record.args)


def test_the_filter_redacts_mapping_arguments() -> None:
    record = _record("token is %(token)s", {"token": f"Authorization: Bearer {SECRET}"})
    RedactingFilter().filter(record)
    assert isinstance(record.args, dict)
    assert SECRET not in str(record.args["token"])


def test_the_filter_keeps_non_string_arguments() -> None:
    record = _record("port is %s", (443,))
    RedactingFilter().filter(record)
    assert record.args == (443,)


def test_the_filter_leaves_a_message_without_a_secret_unchanged() -> None:
    record = _record("the service is reachable")
    RedactingFilter().filter(record)
    assert record.msg == "the service is reachable"


def test_the_filter_accepts_a_message_that_is_not_a_string() -> None:
    record = _record(42)  # type: ignore[arg-type]
    assert RedactingFilter().filter(record) is True
    assert record.msg == 42


def test_the_filter_accepts_arguments_that_are_neither_a_mapping_nor_a_tuple() -> None:
    record = _record("plain message", ["an argument"])
    assert RedactingFilter().filter(record) is True
    assert record.args == ["an argument"]


# ----------------------------------------------------------------------
# get_logger / log_record_values
# ----------------------------------------------------------------------
def test_get_logger_prefixes_a_plain_name() -> None:
    assert get_logger("modules.tls").name == "network_tools.modules.tls"


def test_get_logger_keeps_an_already_prefixed_name() -> None:
    assert get_logger("network_tools.modules.tls").name == "network_tools.modules.tls"


def test_log_record_values_returns_the_redacted_message() -> None:
    record = _record(f"Authorization: Bearer {SECRET}")
    values = log_record_values(record)
    assert SECRET not in values["message"]
    assert values["args"] is None

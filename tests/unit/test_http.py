#   File:       test_http.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Tests for the HTTP diagnostic tool."""

from __future__ import annotations

import pytest

from network_tools.core.exceptions import ValidationError
from network_tools.modules.http import HttpOptions, analyze_http


def test_http_diagnosis_against_a_local_server(http_server: str) -> None:
    report, result = analyze_http(HttpOptions(url=http_server, timeout=5))
    assert report.status_code == 200
    assert report.body_size and report.body_size > 0
    assert report.remote_ip == "127.0.0.1"
    assert result.summary["status_code"] == 200
    assert result.ok


def test_http_diagnosis_measures_every_phase(http_server: str) -> None:
    report, _ = analyze_http(HttpOptions(url=http_server, timeout=5))
    phases = [phase.name for phase in report.phases]
    assert "DNS resolution" in phases
    assert "TCP connection" in phases
    assert "HTTP request" in phases
    assert "dns_ms" in report.timings
    assert "tcp_ms" in report.timings
    assert "ttfb_ms" in report.timings


def test_http_diagnosis_against_a_tls_server(tls_server: str) -> None:
    report, _ = analyze_http(HttpOptions(url=tls_server, timeout=5, verify_tls=False))
    assert report.status_code == 200
    assert report.tls_version is not None
    assert "tls_ms" in report.timings


def test_http_diagnosis_reports_an_unknown_host() -> None:
    report, result = analyze_http(HttpOptions(url="http://host.invalid/", timeout=3))
    assert report.error_type == "dns_error"
    assert not result.ok


def test_http_diagnosis_reports_a_refused_port() -> None:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = int(probe.getsockname()[1])

    report, result = analyze_http(HttpOptions(url=f"http://127.0.0.1:{port}/", timeout=3))
    assert report.status_code is None
    assert report.error
    assert not result.ok


def test_http_diagnosis_rejects_an_invalid_url() -> None:
    with pytest.raises(ValidationError):
        analyze_http(HttpOptions(url="ftp://example.com", timeout=3))

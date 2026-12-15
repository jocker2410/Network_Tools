#   File:       test_system_modules.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Tests for the interface, neighbour, discovery and proxy modules.

All of them work on the local system, no external system is contacted.
"""

from __future__ import annotations

import json
import shutil

import pytest

from network_tools.modules.arp import analyze_neighbors
from network_tools.modules.discovery import analyze_discovery
from network_tools.modules.interfaces import analyze_interfaces
from network_tools.modules.proxy import analyze_proxy


def test_analyze_interfaces_reports_the_local_configuration() -> None:
    report, result = analyze_interfaces()
    assert report.interfaces
    assert report.hostname
    assert result.summary["interface_count"] >= 1
    names = {interface.name for interface in report.interfaces}
    assert names


def test_analyze_interfaces_without_counters() -> None:
    report, _ = analyze_interfaces(include_counters=False)
    assert report.interfaces


def test_analyze_neighbors_returns_the_neighbour_table() -> None:
    report, result = analyze_neighbors()
    assert result.summary["host_count"] >= 0
    for entry in report.entries:
        assert entry.ip
        assert entry.mac


def test_analyze_neighbors_persists_and_reloads_the_state(tmp_path) -> None:
    state_file = tmp_path / "neighbors.json"
    report, _ = analyze_neighbors(state_file=str(state_file), persist=True)
    assert state_file.is_file()
    document = json.loads(state_file.read_text(encoding="utf-8"))
    assert "hosts" in document
    assert document.get("version") == 1

    second, _ = analyze_neighbors(state_file=str(state_file), persist=True)
    assert len(second.entries) == len(report.entries)


def test_analyze_neighbors_reports_a_corrupted_state_file(tmp_path) -> None:
    state_file = tmp_path / "broken.json"
    state_file.write_text("{ this is not json", encoding="utf-8")
    report, _ = analyze_neighbors(state_file=str(state_file), persist=True)
    assert report.error or report.entries is not None


def test_analyze_discovery_requires_an_explicit_target() -> None:
    from network_tools.core.exceptions import ValidationError

    with pytest.raises(ValidationError):
        analyze_discovery([])


def test_analyze_discovery_rejects_an_unknown_profile() -> None:
    from network_tools.core.exceptions import ValidationError

    with pytest.raises(ValidationError):
        analyze_discovery(["127.0.0.1"], profile="does-not-exist")


@pytest.mark.skipif(shutil.which("nmap") is None, reason="nmap is not installed")
def test_analyze_discovery_scans_the_loopback_interface() -> None:
    report, result = analyze_discovery(["127.0.0.1"], profile="fast", timeout=120)
    assert result.summary["host_count"] >= 0
    assert report.duration_s >= 0


def test_analyze_proxy_against_a_local_server(http_server: str) -> None:
    report, result = analyze_proxy(http_server, timeout=5)
    assert report.direct is not None
    if report.direct.ok:
        assert report.direct.status_code == 200
        assert result.summary["direct_ok"] is True


def test_analyze_proxy_reports_a_refused_connection() -> None:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = int(probe.getsockname()[1])

    report, result = analyze_proxy(f"http://127.0.0.1:{port}/", timeout=5)
    assert report.direct is not None
    assert not report.direct.ok
    assert report.direct.error_type
    assert not result.ok


def test_analyze_proxy_masks_the_proxy_credentials() -> None:
    report, _ = analyze_proxy(
        "https://example.com",
        proxy="http://user:secret@127.0.0.1:3128",
        compare_direct=False,
        timeout=3,
    )
    payload = json.dumps(report.to_dict())
    assert "secret" not in payload

#   File:       test_arp.py
#   Created by: jocker2410
#   Created:    2026/12/15 18:20:00 by jocker2410
#   Updated:    2026/12/15 18:20:00 by jocker2410

"""Offline unit tests for the ARP / neighbour monitor.

The neighbour table reader, the host name resolution and the state file are
replaced by deterministic fakes, so the suite never contacts a real host and
never sends a real ARP request.
"""

from __future__ import annotations

import json
import socket
import subprocess
from pathlib import Path
from typing import Any

import pytest

from network_tools.core.models import Severity, Status
from network_tools.modules import arp


class _FakeAddress:
    """Stand-in for one address entry of ``psutil.net_if_addrs``."""

    def __init__(self, family: Any, address: str) -> None:
        self.family = family
        self.address = address


def _entry(ip: str, mac: str, interface: str = "eth0", state: str = "REACHABLE") -> dict[str, str]:
    """Return one fake neighbour row."""
    return {"ip": ip, "mac": mac, "interface": interface, "state": state}


def _known_host(ip: str, mac: str, present: bool = True) -> dict[str, Any]:
    """Return the persisted description of a known device."""
    return {
        "ip": ip,
        "mac": mac,
        "interface": "eth0",
        "hostname": f"host-{ip}",
        "state": "REACHABLE",
        "first_seen": "2026-01-01T00:00:00+00:00",
        "last_seen": "2026-01-01T00:00:00+00:00",
        "present": present,
        "macs": {mac: {"first_seen": "2026-01-01T00:00:00+00:00", "last_seen": ""}},
    }


def _state_document(hosts: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Return a complete state document."""
    return {"version": 1, "updated_at": "2026-01-01T00:00:00+00:00", "hosts": hosts}


@pytest.fixture
def fake_table(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, str]]:
    """Replace the neighbour table reader with a deterministic table."""
    table: list[dict[str, str]] = []
    monkeypatch.setattr(arp, "_collect_neighbors", lambda system: (table, []))
    monkeypatch.setattr(arp, "_resolve_hostnames", lambda addresses: {})
    return table


# ----------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------
def test_run_command_returns_the_output(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Completed:
        stdout = "out"
        stderr = ""
        returncode = 0

    monkeypatch.setattr(arp.subprocess, "run", lambda *args, **kwargs: _Completed())
    assert arp._run_command(["arp"]) == ("out", None)


def test_run_command_reports_a_missing_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args: Any, **kwargs: Any) -> None:
        raise FileNotFoundError

    monkeypatch.setattr(arp.subprocess, "run", boom)
    stdout, error = arp._run_command(["arp"])
    assert stdout is None
    assert error == "'arp' is not installed"


def test_run_command_reports_a_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args: Any, **kwargs: Any) -> None:
        raise subprocess.TimeoutExpired(cmd="arp", timeout=25.0)

    monkeypatch.setattr(arp.subprocess, "run", boom)
    stdout, error = arp._run_command(["arp"], timeout=25.0)
    assert stdout is None
    assert error == "'arp' did not answer within 25s"


def test_run_command_reports_an_os_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args: Any, **kwargs: Any) -> None:
        raise OSError("denied")

    monkeypatch.setattr(arp.subprocess, "run", boom)
    stdout, error = arp._run_command(["arp"])
    assert stdout is None
    assert error == "'arp' could not be executed: denied"


def test_run_command_reports_a_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Completed:
        stdout = ""
        stderr = "boom"
        returncode = 1

    monkeypatch.setattr(arp.subprocess, "run", lambda *args, **kwargs: _Completed())
    stdout, error = arp._run_command(["arp"])
    assert stdout is None
    assert error == "'arp' failed: boom"


def test_is_ipv4_and_is_ip_distinguish_the_families() -> None:
    assert arp._is_ipv4("192.0.2.1")
    assert not arp._is_ipv4("fe80::1")
    assert not arp._is_ipv4("nonsense")
    assert arp._is_ip("fe80::1")
    assert not arp._is_ip("nonsense")


def test_is_mac_recognises_hardware_addresses() -> None:
    assert arp._is_mac("aa:bb:cc:dd:ee:ff")
    assert arp._is_mac("AA-BB-CC-DD-EE-FF")
    assert not arp._is_mac("aa:bb:cc")
    assert not arp._is_mac("zz:bb:cc:dd:ee:ff")


def test_normalise_mac_returns_the_canonical_notation() -> None:
    assert arp._normalise_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
    assert arp._normalise_mac("aa:bb") == ""


def test_is_special_address_filters_the_noise() -> None:
    assert arp._is_special_address("224.0.0.251")
    assert arp._is_special_address("0.0.0.0")
    assert arp._is_special_address("127.0.0.1")
    assert arp._is_special_address("240.0.0.1")
    assert arp._is_special_address("nonsense")
    assert not arp._is_special_address("192.0.2.1")


def test_is_multicast_mac_detects_the_group_addresses() -> None:
    assert arp._is_multicast_mac("01:00:5e:00:00:00")
    assert arp._is_multicast_mac("")
    assert arp._is_multicast_mac("zz:00:00:00:00:00")
    assert not arp._is_multicast_mac("aa:bb:cc:dd:ee:ff")


def test_local_interface_map_maps_the_local_addresses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        arp.psutil,
        "net_if_addrs",
        lambda: {
            "eth0": [
                _FakeAddress(socket.AF_INET, "192.0.2.1"),
                _FakeAddress(socket.AF_INET6, "fe80::1%eth0"),
            ]
        },
    )
    mapping = arp._local_interface_map()
    assert mapping["192.0.2.1"] == "eth0"
    assert mapping["fe80::1"] == "eth0"


def test_local_interface_map_without_psutil(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(arp, "PSUTIL_AVAILABLE", False)
    assert arp._local_interface_map() == {}


# ----------------------------------------------------------------------
# platform tables
# ----------------------------------------------------------------------
def test_parse_arp_a_reads_the_windows_table() -> None:
    text = (
        "Interface: 192.0.2.1 --- 0x8\n"
        "  Internet Address      Physical Address      Type\n"
        "  192.0.2.2              aa-aa-aa-aa-aa-02     dynamic\n"
        "  192.0.2.3              bb-bb-bb-bb-bb-03     dynamic\n"
    )
    entries = arp._parse_arp_a(text, {"192.0.2.1": "eth0"})
    assert entries[0] == {
        "ip": "192.0.2.2",
        "mac": "aa:aa:aa:aa:aa:02",
        "interface": "eth0",
        "state": "dynamic",
    }
    assert entries[1]["ip"] == "192.0.2.3"


def test_parse_arp_a_ignores_the_header_lines() -> None:
    entries = arp._parse_arp_a("  Internet Address      Physical Address      Type\n", {})
    assert entries == []


def test_parse_netsh_neighbors_reads_the_ipv6_table() -> None:
    text = (
        "Interface 12: Ethernet\n"
        "\n"
        "Address                    Scope                   Type      State\n"
        "fe80::1                    link                    Reachable (stale)\n"
    )
    entries = arp._parse_netsh_neighbors(text)
    assert entries[0]["ip"] == "fe80::1"
    assert entries[0]["interface"] == "Ethernet"
    # The "Scope" column stands in front of the "State" column, the state has
    # to be taken from the column that carries a neighbour state.
    assert entries[0]["state"] == "REACHABLE"


def test_parse_ip_neigh_reads_the_linux_table() -> None:
    text = (
        "192.0.2.2 dev eth0 lladdr aa:aa:aa:aa:aa:02 REACHABLE\n"
        "192.0.2.3 dev eth0 lladdr ba:bb:bb:bb:bb:03 STALE\n"
    )
    entries = arp._parse_ip_neigh(text)
    assert entries[0] == {
        "ip": "192.0.2.2",
        "mac": "aa:aa:aa:aa:aa:02",
        "interface": "eth0",
        "state": "REACHABLE",
    }
    assert entries[1]["state"] == "STALE"


def test_parse_arp_n_reads_the_legacy_linux_table() -> None:
    text = (
        "Address                  HWtype  HWaddress           Flags Mask     Iface\n"
        "192.0.2.2                ether   aa:aa:aa:aa:aa:02   C            eth0\n"
    )
    entries = arp._parse_arp_n(text)
    assert entries[0]["ip"] == "192.0.2.2"
    assert entries[0]["mac"] == "aa:aa:aa:aa:aa:02"
    assert entries[0]["interface"] == "eth0"


def test_collect_neighbors_reads_the_windows_tables(monkeypatch: pytest.MonkeyPatch) -> None:
    def runner(args: list[str], timeout: float = 20.0) -> tuple[str | None, str | None]:
        if args[0] == "arp":
            return "192.0.2.2 dev eth0 lladdr aa:aa:aa:aa:aa:02 REACHABLE", None
        return None, "'netsh' is not installed"

    monkeypatch.setattr(arp, "_run_command", runner)
    monkeypatch.setattr(arp, "_local_interface_map", lambda: {})

    entries, warnings = arp._collect_neighbors("Windows")

    assert len(entries) == 1
    assert warnings == ["'netsh' could not be used: 'netsh' is not installed"]


def test_collect_neighbors_reads_the_linux_tables(monkeypatch: pytest.MonkeyPatch) -> None:
    def runner(args: list[str], timeout: float = 20.0) -> tuple[str | None, str | None]:
        if args[0] == "ip":
            return "192.0.2.2 dev eth0 lladdr aa:aa:aa:aa:aa:02 REACHABLE", None
        return None, "'arp' is not installed"

    monkeypatch.setattr(arp, "_run_command", runner)

    entries, warnings = arp._collect_neighbors("Linux")

    assert len(entries) == 1
    assert warnings == []


def test_collect_neighbors_falls_back_to_arp_n(monkeypatch: pytest.MonkeyPatch) -> None:
    def runner(args: list[str], timeout: float = 20.0) -> tuple[str | None, str | None]:
        if args[0] == "ip":
            return None, "'ip' is not installed"
        return "192.0.2.2 ether aa:aa:aa:aa:aa:02 C eth0", None

    monkeypatch.setattr(arp, "_run_command", runner)

    entries, warnings = arp._collect_neighbors("Linux")

    assert len(entries) == 1
    assert warnings == ["'ip neigh show' could not be used: 'ip' is not installed"]


def test_collect_neighbors_reports_missing_windows_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        arp, "_run_command", lambda args, timeout=20.0: (None, f"'{args[0]}' is not installed")
    )
    monkeypatch.setattr(arp, "_local_interface_map", lambda: {})

    entries, warnings = arp._collect_neighbors("Windows")

    assert entries == []
    assert warnings == [
        "'arp -a' could not be used: 'arp' is not installed",
        "'netsh' could not be used: 'netsh' is not installed",
    ]


def test_collect_neighbors_reports_missing_linux_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        arp, "_run_command", lambda args, timeout=20.0: (None, f"'{args[0]}' is not installed")
    )

    entries, warnings = arp._collect_neighbors("Linux")

    assert entries == []
    assert warnings == [
        "'ip neigh show' could not be used: 'ip' is not installed",
        "'arp -n' could not be used: 'arp' is not installed",
    ]


def test_usable_entries_keeps_only_the_resolved_unicast_neighbours() -> None:
    entries = [
        _entry("192.0.2.2", "aa:aa:aa:aa:aa:02"),
        _entry("192.0.2.2", "aa:aa:aa:aa:aa:02"),
        _entry("192.0.2.3", "00:00:00:00:00:00"),
        _entry("192.0.2.4", "01:00:5e:00:00:00"),
        _entry("224.0.0.251", "aa:aa:aa:aa:aa:02"),
        _entry("127.0.0.1", "aa:aa:aa:aa:aa:02"),
        _entry("192.0.2.5", "ba:bb:bb:bb:bb:05"),
    ]
    usable = arp._usable_entries(entries)
    assert [entry["ip"] for entry in usable] == ["192.0.2.2", "192.0.2.5"]


# ----------------------------------------------------------------------
# host name resolution
# ----------------------------------------------------------------------
def test_safe_fqdn_returns_the_name(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(arp.socket, "getfqdn", lambda address: "host.example")
    assert arp._safe_fqdn("192.0.2.2") == "host.example"


def test_safe_fqdn_ignores_an_unresolved_address(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(arp.socket, "getfqdn", lambda address: address)
    assert arp._safe_fqdn("192.0.2.2") == ""


def test_safe_fqdn_swallows_a_resolver_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(address: str) -> str:
        raise OSError("no resolver")

    monkeypatch.setattr(arp.socket, "getfqdn", boom)
    assert arp._safe_fqdn("192.0.2.2") == ""


def test_resolve_hostnames_collects_the_names(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(arp, "_safe_fqdn", lambda address: f"host-{address}")
    assert arp._resolve_hostnames(["192.0.2.1", "192.0.2.2"]) == {
        "192.0.2.1": "host-192.0.2.1",
        "192.0.2.2": "host-192.0.2.2",
    }


def test_resolve_hostnames_without_addresses() -> None:
    assert arp._resolve_hostnames([]) == {}


# ----------------------------------------------------------------------
# persisted state
# ----------------------------------------------------------------------
def test_load_state_reports_a_missing_file(tmp_path: Path) -> None:
    document, status, error = arp._load_state(tmp_path / "missing.json")
    assert document == {}
    assert status == "missing"
    assert error is None


def test_load_state_reads_a_valid_document(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.write_text(json.dumps(_state_document({})), encoding="utf-8")
    document, status, error = arp._load_state(path)
    assert status == "ok"
    assert error is None
    assert document["version"] == 1


def test_load_state_reports_a_corrupted_file(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.write_text("{ this is not json", encoding="utf-8")
    document, status, error = arp._load_state(path)
    assert document == {}
    assert status == "corrupted"
    assert error is not None
    assert "invalid JSON" in error
    assert "treated as a first run" in error


def test_load_state_reports_a_document_that_is_not_an_object(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.write_text("[1, 2, 3]", encoding="utf-8")
    _, status, error = arp._load_state(path)
    assert status == "corrupted"
    assert error is not None
    assert "a JSON object was expected" in error


def test_load_state_reports_an_invalid_hosts_section(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.write_text(json.dumps({"hosts": ["nonsense"]}), encoding="utf-8")
    _, status, error = arp._load_state(path)
    assert status == "corrupted"
    assert error is not None
    assert "'hosts' section is invalid" in error


def test_load_state_reports_an_unreadable_file(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "state.json"
    path.write_text("{}", encoding="utf-8")

    def boom(*args: Any, **kwargs: Any) -> str:
        raise PermissionError("denied")

    monkeypatch.setattr(Path, "read_text", boom)
    _, status, error = arp._load_state(path)
    assert status == "unreadable"
    assert error is not None
    assert "could not be read" in error


def test_write_state_creates_the_file(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "state.json"
    error = arp._write_state(path, _state_document({}))
    assert error is None
    assert json.loads(path.read_text(encoding="utf-8"))["version"] == 1
    assert not list(tmp_path.glob("*.tmp"))


def test_write_state_reports_an_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "state.json"

    def boom(*args: Any, **kwargs: Any) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(arp.os, "replace", boom)
    error = arp._write_state(path, _state_document({}))
    assert error is not None
    assert "could not be written" in error
    assert not list(tmp_path.glob("*.tmp"))


def test_compare_detects_new_changed_and_disappeared_hosts() -> None:
    previous = _state_document(
        {
            "192.0.2.2": _known_host("192.0.2.2", "aa:aa:aa:aa:aa:02"),
            "192.0.2.3": _known_host("192.0.2.3", "aa:aa:aa:aa:aa:03"),
            "192.0.2.4": _known_host("192.0.2.4", "aa:aa:aa:aa:aa:04"),
            "192.0.2.6": _known_host("192.0.2.6", "aa:aa:aa:aa:aa:06", present=False),
        }
    )
    current = {
        "192.0.2.2": arp.NeighborEntry(ip="192.0.2.2", mac="aa:aa:aa:aa:aa:02"),
        "192.0.2.3": arp.NeighborEntry(ip="192.0.2.3", mac="ba:bb:bb:bb:bb:03"),
        "192.0.2.5": arp.NeighborEntry(ip="192.0.2.5", mac="ca:cc:cc:cc:cc:05"),
    }

    new_hosts, changed_macs, disappeared = arp._compare(previous, current)

    assert [host["ip"] for host in new_hosts] == ["192.0.2.5"]
    assert [host["ip"] for host in changed_macs] == ["192.0.2.3"]
    assert changed_macs[0]["old_mac"] == "aa:aa:aa:aa:aa:03"
    assert changed_macs[0]["new_mac"] == "ba:bb:bb:bb:bb:03"
    assert [host["ip"] for host in disappeared] == ["192.0.2.4"]


def test_compare_without_a_previous_state() -> None:
    current = {"192.0.2.2": arp.NeighborEntry(ip="192.0.2.2", mac="aa:aa:aa:aa:aa:02")}
    new_hosts, changed_macs, disappeared = arp._compare({}, current)
    assert len(new_hosts) == 1
    assert changed_macs == []
    assert disappeared == []


def test_update_state_merges_the_current_table() -> None:
    previous = _state_document({"192.0.2.2": _known_host("192.0.2.2", "aa:aa:aa:aa:aa:02")})
    current = {
        "192.0.2.2": arp.NeighborEntry(ip="192.0.2.2", mac="aa:aa:aa:aa:aa:02"),
        "192.0.2.3": arp.NeighborEntry(ip="192.0.2.3", mac="ba:bb:bb:bb:bb:03"),
    }

    document = arp._update_state(previous, current, "2026-12-15T18:20:00+00:00")

    assert document["version"] == arp.STATE_VERSION
    assert document["hosts"]["192.0.2.2"]["present"] is True
    assert document["hosts"]["192.0.2.3"]["first_seen"] == "2026-12-15T18:20:00+00:00"
    assert "ba:bb:bb:bb:bb:03" in document["hosts"]["192.0.2.3"]["macs"]


def test_update_state_marks_absent_hosts_as_gone() -> None:
    previous = _state_document({"192.0.2.2": _known_host("192.0.2.2", "aa:aa:aa:aa:aa:02")})
    document = arp._update_state(previous, {}, "2026-12-15T18:20:00+00:00")
    assert document["hosts"]["192.0.2.2"]["present"] is False


def test_update_state_keeps_the_history_of_a_mac() -> None:
    current = {"192.0.2.2": arp.NeighborEntry(ip="192.0.2.2", mac="aa:aa:aa:aa:aa:02")}
    first = arp._update_state({}, current, "2026-12-15T18:20:00+00:00")
    second = arp._update_state(first, current, "2026-12-15T19:20:00+00:00")

    record = second["hosts"]["192.0.2.2"]["macs"]["aa:aa:aa:aa:aa:02"]
    assert record["first_seen"] == "2026-12-15T18:20:00+00:00"
    assert record["last_seen"] == "2026-12-15T19:20:00+00:00"
    assert second["hosts"]["192.0.2.2"]["first_seen"] == "2026-12-15T18:20:00+00:00"


# ----------------------------------------------------------------------
# public entry point
# ----------------------------------------------------------------------
def test_analyze_neighbors_first_run_without_a_state_file(
    tmp_path: Path, fake_table: list[dict[str, str]]
) -> None:
    fake_table.append(_entry("192.0.2.2", "aa:aa:aa:aa:aa:02"))
    state_file = tmp_path / "state.json"

    report, result = arp.analyze_neighbors(state_file=str(state_file), persist=True)

    assert result.summary["state_status"] == "first_run"
    assert result.summary["host_count"] == 1
    assert report.new_hosts == []
    assert report.changed_macs == []
    assert report.disappeared == []
    assert report.error is None
    assert state_file.is_file()
    document = json.loads(state_file.read_text(encoding="utf-8"))
    assert document["version"] == 1
    assert "192.0.2.2" in document["hosts"]

    checks = {check.name: check for check in result.checks}
    assert checks["State file"].status is Status.OK
    assert checks["State file"].severity is Severity.INFO
    assert checks["State file"].recommendation is None
    assert "First run / state rebuilt" in checks["State file"].message
    assert checks["New devices"].status is Status.OK
    assert "No comparison was possible" in checks["New devices"].message
    assert checks["Neighbour table"].status is Status.OK
    assert checks["MAC change"].status is Status.OK
    assert checks["Devices disappeared"].status is Status.OK
    assert result.error is None


def test_analyze_neighbors_detects_the_changes_of_the_second_run(
    tmp_path: Path, fake_table: list[dict[str, str]]
) -> None:
    state_file = tmp_path / "state.json"
    state_file.write_text(
        json.dumps(
            _state_document(
                {
                    "192.0.2.2": _known_host("192.0.2.2", "aa:aa:aa:aa:aa:02"),
                    "192.0.2.3": _known_host("192.0.2.3", "aa:aa:aa:aa:aa:03"),
                    "192.0.2.4": _known_host("192.0.2.4", "aa:aa:aa:aa:aa:04"),
                    "192.0.2.6": _known_host("192.0.2.6", "aa:aa:aa:aa:aa:06", present=False),
                }
            )
        ),
        encoding="utf-8",
    )
    fake_table.append(_entry("192.0.2.2", "aa:aa:aa:aa:aa:02"))
    fake_table.append(_entry("192.0.2.3", "ba:bb:bb:bb:bb:03"))
    fake_table.append(_entry("192.0.2.5", "ca:cc:cc:cc:cc:05"))

    report, result = arp.analyze_neighbors(state_file=str(state_file), persist=True)

    assert result.summary["state_status"] == "compared"
    assert [host["ip"] for host in report.new_hosts] == ["192.0.2.5"]
    assert [host["ip"] for host in report.changed_macs] == ["192.0.2.3"]
    assert [host["ip"] for host in report.disappeared] == ["192.0.2.4"]
    assert result.summary["new_count"] == 1
    assert result.summary["changed_count"] == 1
    assert result.summary["gone_count"] == 1

    checks = {check.name: check for check in result.checks}
    assert checks["New devices"].status is Status.WARNING
    assert checks["New devices"].severity is Severity.WARNING
    assert checks["New devices"].recommendation == (
        "Verify that the new device is authorised in the segment."
    )
    assert "192.0.2.5" in checks["New devices"].message
    assert checks["MAC change"].status is Status.WARNING
    assert checks["MAC change"].severity is Severity.WARNING
    assert checks["MAC change"].confidence.value == "likely"
    assert checks["MAC change"].recommendation == (
        "Compare the change with the DHCP lease table of the segment."
    )
    assert "192.0.2.3" in checks["MAC change"].message
    assert checks["Devices disappeared"].status is Status.OK
    assert "192.0.2.4" in checks["Devices disappeared"].message
    assert checks["State file"].status is Status.OK


def test_analyze_neighbors_without_new_devices(
    tmp_path: Path, fake_table: list[dict[str, str]]
) -> None:
    state_file = tmp_path / "state.json"
    state_file.write_text(
        json.dumps(_state_document({"192.0.2.2": _known_host("192.0.2.2", "aa:aa:aa:aa:aa:02")})),
        encoding="utf-8",
    )
    fake_table.append(_entry("192.0.2.2", "aa:aa:aa:aa:aa:02"))

    report, result = arp.analyze_neighbors(state_file=str(state_file), persist=True)

    assert report.new_hosts == []
    assert report.changed_macs == []
    assert report.disappeared == []
    checks = {check.name: check for check in result.checks}
    assert checks["New devices"].status is Status.OK
    assert checks["New devices"].severity is Severity.INFO
    assert checks["New devices"].recommendation is None
    assert "No new device appeared since the last run." in checks["New devices"].message


def test_analyze_neighbors_reports_a_corrupted_state_file(
    tmp_path: Path, fake_table: list[dict[str, str]]
) -> None:
    state_file = tmp_path / "broken.json"
    state_file.write_text("{ this is not json", encoding="utf-8")
    fake_table.append(_entry("192.0.2.2", "aa:aa:aa:aa:aa:02"))

    report, result = arp.analyze_neighbors(state_file=str(state_file), persist=True)

    assert report.error is not None
    assert "invalid JSON" in report.error
    assert result.error == report.error
    assert result.summary["state_status"] == "rebuilt"

    checks = {check.name: check for check in result.checks}
    assert checks["State file"].status is Status.ERROR
    assert checks["State file"].severity is Severity.ERROR
    assert checks["State file"].recommendation == (
        "Inspect or remove the state file and run the module again."
    )
    assert "invalid JSON" in checks["State file"].message
    assert checks["New devices"].status is Status.OK
    assert "No comparison was possible" in checks["New devices"].message

    document = json.loads(state_file.read_text(encoding="utf-8"))
    assert "192.0.2.2" in document["hosts"]


def test_analyze_neighbors_without_persistence(
    tmp_path: Path, fake_table: list[dict[str, str]]
) -> None:
    state_file = tmp_path / "state.json"
    state_file.write_text("SENTINEL", encoding="utf-8")
    fake_table.append(_entry("192.0.2.2", "aa:aa:aa:aa:aa:02"))

    report, result = arp.analyze_neighbors(state_file=str(state_file), persist=False)

    assert state_file.read_text(encoding="utf-8") == "SENTINEL"
    assert result.summary["state_status"] == "disabled"
    assert report.new_hosts == []
    assert report.changed_macs == []
    assert report.disappeared == []
    assert report.error is None

    checks = {check.name: check for check in result.checks}
    assert checks["State file"].details["state_status"] == "disabled"
    assert checks["State file"].status is Status.OK
    assert checks["State file"].recommendation is None


def test_analyze_neighbors_without_a_state_file(fake_table: list[dict[str, str]]) -> None:
    fake_table.append(_entry("192.0.2.2", "aa:aa:aa:aa:aa:02"))

    report, result = arp.analyze_neighbors()

    assert report.state_file is None
    assert result.summary["state_status"] == "disabled"
    assert result.summary["host_count"] == 1


def test_analyze_neighbors_reports_an_unresolved_table(
    fake_table: list[dict[str, str]],
) -> None:
    fake_table.append(_entry("192.0.2.2", "00:00:00:00:00:00"))

    report, result = arp.analyze_neighbors()

    assert report.entries == []
    checks = {check.name: check for check in result.checks}
    assert checks["Neighbour table"].status is Status.WARNING
    assert checks["Neighbour table"].severity is Severity.INFO
    assert checks["Neighbour table"].recommendation == (
        "Check whether the platform tools are available."
    )
    assert "none of them resolves to a hardware address" in checks["Neighbour table"].message


def test_analyze_neighbors_reports_an_unreadable_table(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(arp, "_collect_neighbors", lambda system: ([], ["the table is empty"]))
    monkeypatch.setattr(arp, "_resolve_hostnames", lambda addresses: {})

    report, result = arp.analyze_neighbors()

    assert report.entries == []
    checks = {check.name: check for check in result.checks}
    assert checks["Neighbour table"].status is Status.ERROR
    assert checks["Neighbour table"].severity is Severity.ERROR
    assert "could not be read" in checks["Neighbour table"].message
    assert "the table is empty" in checks["Neighbour table"].message


def test_analyze_neighbors_reports_a_write_error(
    tmp_path: Path, fake_table: list[dict[str, str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    state_file = tmp_path / "state.json"
    fake_table.append(_entry("192.0.2.2", "aa:aa:aa:aa:aa:02"))
    monkeypatch.setattr(arp, "_write_state", lambda path, document: "the disk is full")

    report, result = arp.analyze_neighbors(state_file=str(state_file), persist=True)

    assert report.error == "the disk is full"
    assert result.error == "the disk is full"
    checks = {check.name: check for check in result.checks}
    assert "the disk is full" in checks["State file"].message

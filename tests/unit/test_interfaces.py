#   File:       test_interfaces.py
#   Created by: jocker2410
#   Created:    2026/12/15 18:20:00 by jocker2410
#   Updated:    2026/12/15 18:20:00 by jocker2410

"""Offline unit tests for the network interface analyzer.

Every seam of the module - the platform detection, ``psutil``, the PowerShell
snapshot, the native command line tools and the file system - is replaced by a
deterministic fake, so the suite never touches the network stack of the host.
"""

from __future__ import annotations

import json
import socket
import subprocess
from pathlib import Path
from typing import Any

import pytest

from network_tools.core.models import Severity, Status
from network_tools.modules import interfaces


class _FakeAddress:
    """Stand-in for one address entry of ``psutil.net_if_addrs``."""

    def __init__(
        self,
        family: Any,
        address: str,
        netmask: Any = None,
        broadcast: Any = None,
        scope_id: Any = None,
    ) -> None:
        self.family = family
        self.address = address
        self.netmask = netmask
        self.broadcast = broadcast
        self.scope_id = scope_id


class _FakeStat:
    """Stand-in for one entry of ``psutil.net_if_stats``."""

    def __init__(self, isup: bool = True, mtu: int = 1500, speed: int = 1000, **counters: Any):
        self.isup = isup
        self.mtu = mtu
        self.speed = speed
        self.bytes_recv = counters.get("bytes_recv")
        self.bytes_sent = counters.get("bytes_sent")
        self.packets = counters.get("packets")
        self.errin = counters.get("errin")
        self.errout = counters.get("errout")
        self.dropin = counters.get("dropin")
        self.dropout = counters.get("dropout")


class _Completed:
    """Minimal stand-in for a finished ``subprocess`` call."""

    def __init__(self, stdout: str = "", stderr: str = "", returncode: int = 0) -> None:
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


@pytest.fixture
def fake_files(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """Serve a fixed set of file contents instead of reading the real files."""
    contents: dict[str, str] = {}

    def reader(self: Path, *args: Any, **kwargs: Any) -> str:
        key = str(self).replace("\\", "/")
        if key not in contents:
            raise OSError(f"{key} does not exist")
        return contents[key]

    monkeypatch.setattr(Path, "read_text", reader)
    return contents


def _windows_snapshot() -> dict[str, Any]:
    """Return a Windows snapshot with two default routes and a duplicate address."""
    return {
        "adapters": [
            {
                "Name": "Ethernet",
                "InterfaceDescription": "Intel(R) I219-LM",
                "Status": "Up",
                "MacAddress": "AA-BB-CC-DD-EE-01",
                "LinkSpeed": "1 Gbps",
                "Virtual": False,
                "HardwareInterface": True,
            },
            {
                "Name": "Ethernet 2",
                "InterfaceDescription": "Hyper-V Virtual Adapter",
                "Status": "Up",
                "MacAddress": "AA-BB-CC-DD-EE-02",
                "LinkSpeed": "10 Mbps",
                "Virtual": True,
                "HardwareInterface": False,
            },
            {
                "Name": "Wi-Fi",
                "InterfaceDescription": "Intel(R) Wi-Fi 6E AX211",
                "Status": "Disconnected",
                "MacAddress": "AA-BB-CC-DD-EE-03",
                "LinkSpeed": "",
                "Virtual": False,
                "HardwareInterface": True,
            },
        ],
        "stats": [
            {
                "Name": "Ethernet",
                "ReceivedBytes": 1024,
                "SentBytes": 2048,
                "ReceivedPackets": 10,
                "SentPackets": 12,
                "ReceivedPacketErrors": 0,
                "ReceivedDiscardedPackets": 0,
                "OutboundPacketErrors": 3,
                "OutboundDiscardedPackets": 1,
            },
            {
                "Name": "Wi-Fi",
                "ReceivedBytes": 0,
                "SentBytes": 0,
                "ReceivedPackets": 0,
                "SentPackets": 0,
                "ReceivedPacketErrors": 0,
                "ReceivedDiscardedPackets": 0,
                "OutboundPacketErrors": 0,
                "OutboundDiscardedPackets": 0,
            },
        ],
        "addresses": [
            {"InterfaceAlias": "Ethernet", "IPAddress": "198.51.100.10", "PrefixLength": 24},
            {"InterfaceAlias": "Ethernet", "IPAddress": "fe80::1234", "PrefixLength": 64},
            {"InterfaceAlias": "Ethernet 2", "IPAddress": "198.51.100.10", "PrefixLength": 24},
            {"InterfaceAlias": "Wi-Fi", "IPAddress": "198.51.100.5", "PrefixLength": 24},
        ],
        "routes": [
            {
                "DestinationPrefix": "0.0.0.0/0",
                "NextHop": "198.51.100.1",
                "InterfaceAlias": "Ethernet",
                "RouteMetric": 25,
                "Protocol": "NetMgmt",
            },
            {
                "DestinationPrefix": "0.0.0.0/0",
                "NextHop": "198.51.100.254",
                "InterfaceAlias": "Ethernet 2",
                "RouteMetric": 35,
                "Protocol": "NetMgmt",
            },
            {
                "DestinationPrefix": "198.51.100.0/24",
                "NextHop": "0.0.0.0",
                "InterfaceAlias": "Ethernet",
                "RouteMetric": 281,
                "Protocol": "Local",
            },
            {
                "DestinationPrefix": "::/0",
                "NextHop": "fe80::1",
                "InterfaceAlias": "Ethernet",
                "RouteMetric": 256,
                "Protocol": "NetMgmt",
            },
        ],
        "dns": [
            {"InterfaceAlias": "Ethernet", "ServerAddresses": ["198.51.100.1", "8.8.8.8"]},
            {"InterfaceAlias": "Ethernet 2", "ServerAddresses": "1.1.1.1"},
        ],
    }


def _psutil_fakes() -> tuple[dict[str, list[_FakeAddress]], dict[str, _FakeStat]]:
    """Return the fake address table and the fake statistics of the host."""
    addresses = {
        "Ethernet": [
            _FakeAddress(
                socket.AF_INET,
                "198.51.100.10",
                netmask="255.255.255.0",
                broadcast="198.51.100.255",
            ),
            _FakeAddress(socket.AF_INET6, "fe80::1234", netmask="ffff:ffff:ffff:ffff::"),
            _FakeAddress(interfaces.psutil.AF_LINK, "aa:bb:cc:dd:ee:01"),
        ],
        "Ethernet 2": [
            _FakeAddress(socket.AF_INET, "198.51.100.10", netmask="255.255.255.0"),
            _FakeAddress(interfaces.psutil.AF_LINK, "aa:bb:cc:dd:ee:02"),
        ],
        "Wi-Fi": [
            _FakeAddress(socket.AF_INET, "198.51.100.5", netmask="255.255.255.0"),
            _FakeAddress(interfaces.psutil.AF_LINK, "aa:bb:cc:dd:ee:03"),
        ],
    }
    stats = {
        "Ethernet": _FakeStat(
            isup=True,
            mtu=1500,
            speed=1000,
            bytes_recv=1024,
            bytes_sent=2048,
            packets=12,
            errout=3,
            dropout=1,
        ),
        "Ethernet 2": _FakeStat(isup=True, mtu=1500, speed=10),
        "Wi-Fi": _FakeStat(isup=False, mtu=1500, speed=0),
    }
    return addresses, stats


def _windows_runner(snapshot: dict[str, Any]) -> Any:
    """Return a fake command runner that answers the PowerShell snapshot."""

    def runner(args: list[str], timeout: float = 20.0) -> tuple[str | None, str | None]:
        if args[0] in ("powershell", "pwsh"):
            return json.dumps(snapshot), None
        return None, f"'{args[0]}' is not installed"

    return runner


# ----------------------------------------------------------------------
# generic helpers
# ----------------------------------------------------------------------
def test_run_command_returns_the_output(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        interfaces.subprocess, "run", lambda *args, **kwargs: _Completed(stdout="out")
    )
    assert interfaces._run_command(["echo"]) == ("out", None)


def test_run_command_reports_a_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        interfaces.subprocess,
        "run",
        lambda *args, **kwargs: _Completed(stderr="boom", returncode=1),
    )
    stdout, error = interfaces._run_command(["ip"])
    assert stdout is None
    assert error == "'ip' failed: boom"


def test_run_command_reports_a_failure_without_a_detail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        interfaces.subprocess, "run", lambda *args, **kwargs: _Completed(returncode=7)
    )
    stdout, error = interfaces._run_command(["ip"])
    assert stdout is None
    assert error == "'ip' failed: 7"


def test_run_command_reports_a_missing_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args: Any, **kwargs: Any) -> None:
        raise FileNotFoundError

    monkeypatch.setattr(interfaces.subprocess, "run", boom)
    stdout, error = interfaces._run_command(["ip"])
    assert stdout is None
    assert error == "'ip' is not installed"


def test_run_command_reports_a_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args: Any, **kwargs: Any) -> None:
        raise subprocess.TimeoutExpired(cmd="ip", timeout=20.0)

    monkeypatch.setattr(interfaces.subprocess, "run", boom)
    stdout, error = interfaces._run_command(["ip"])
    assert stdout is None
    assert error == "'ip' did not answer within 20s"


def test_run_command_reports_an_os_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args: Any, **kwargs: Any) -> None:
        raise OSError("denied")

    monkeypatch.setattr(interfaces.subprocess, "run", boom)
    stdout, error = interfaces._run_command(["ip"])
    assert stdout is None
    assert error == "'ip' could not be executed: denied"


def test_json_records_accepts_objects_and_lists() -> None:
    assert interfaces._json_records('{"a": 1}') == [{"a": 1}]
    assert interfaces._json_records('[{"a": 1}, 5]') == [{"a": 1}]


def test_json_records_ignores_broken_documents() -> None:
    assert interfaces._json_records("not json") == []
    assert interfaces._json_records('"text"') == []


def test_as_int_converts_and_rejects() -> None:
    assert interfaces._as_int("12") == 12
    assert interfaces._as_int(12.9) == 12
    assert interfaces._as_int(None) is None
    assert interfaces._as_int(True) is None
    assert interfaces._as_int("abc") is None


def test_is_ip_recognises_addresses() -> None:
    assert interfaces._is_ip("198.51.100.1")
    assert interfaces._is_ip("fe80::1")
    assert not interfaces._is_ip("not-an-address")


def test_normalise_mac_uses_the_canonical_notation() -> None:
    assert interfaces._normalise_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
    assert interfaces._normalise_mac("aa.bb.cc.dd.ee.ff") == "aa:bb:cc:dd:ee:ff"
    assert interfaces._normalise_mac("") == ""
    assert interfaces._normalise_mac("aa:bb") == "aa:bb"


def test_parse_link_speed_understands_the_common_units() -> None:
    assert interfaces._parse_link_speed("1 Gbps") == 1000
    assert interfaces._parse_link_speed("100 Mbps") == 100
    assert interfaces._parse_link_speed("10 mbps") == 10
    assert interfaces._parse_link_speed("") is None
    assert interfaces._parse_link_speed("unknown") is None


def test_prefix_length_derives_the_prefix() -> None:
    assert interfaces._prefix_length(False, "255.255.255.0") == 24
    assert interfaces._prefix_length(True, "64") == 64
    assert interfaces._prefix_length(True, "ffff::") is None
    assert interfaces._prefix_length(False, "abc") is None
    assert interfaces._prefix_length(False, "") is None
    assert interfaces._prefix_length(False, 255) == 8


def test_netmask_from_prefix_builds_the_mask() -> None:
    assert interfaces._netmask_from_prefix(24, False) == "255.255.255.0"
    assert interfaces._netmask_from_prefix(64, True) == "64"
    assert interfaces._netmask_from_prefix(33, False) == ""


def test_ipv4_broadcast_computes_the_broadcast_address() -> None:
    assert interfaces._ipv4_broadcast("192.0.2.5", "255.255.255.0") == "192.0.2.255"
    assert interfaces._ipv4_broadcast("192.0.2.5", "broken") is None
    assert interfaces._ipv4_broadcast("", None) is None


def test_is_loopback_interface_recognises_the_loopback_names() -> None:
    assert interfaces._is_loopback_interface("lo")
    assert interfaces._is_loopback_interface("Loopback Pseudo-Interface 1")
    assert not interfaces._is_loopback_interface("Ethernet")


# ----------------------------------------------------------------------
# psutil based collection
# ----------------------------------------------------------------------
def test_psutil_address_derives_prefix_and_broadcast() -> None:
    entry = _FakeAddress(
        socket.AF_INET, "198.51.100.10", netmask="255.255.255.0", broadcast="198.51.100.255"
    )
    assert interfaces._psutil_address(entry) == {
        "family": "IPv4",
        "address": "198.51.100.10",
        "netmask": "255.255.255.0",
        "prefix_length": 24,
        "broadcast": "198.51.100.255",
        "scope": "",
    }


def test_psutil_address_handles_ipv6_and_missing_values() -> None:
    entry = _FakeAddress(socket.AF_INET6, "fe80::1", netmask="64", scope_id=3)
    address = interfaces._psutil_address(entry)
    assert address["family"] == "IPv6"
    assert address["prefix_length"] == 64
    assert address["scope"] == "3"
    assert address["broadcast"] == ""

    empty = interfaces._psutil_address(_FakeAddress(socket.AF_INET, ""))
    assert empty["netmask"] == ""
    assert empty["prefix_length"] is None


def test_psutil_counters_only_keeps_numeric_values() -> None:
    stat = _FakeStat(bytes_recv=10, bytes_sent=20, packets=3, errout=1)
    counters = interfaces._psutil_counters(stat)
    assert counters["rx_bytes"] == 10
    assert counters["tx_bytes"] == 20
    assert counters["rx_packets"] == 3
    assert counters["tx_errors"] == 1
    assert "rx_errors" not in counters


def test_psutil_interfaces_collects_addresses_and_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    addresses, stats = _psutil_fakes()
    monkeypatch.setattr(interfaces.psutil, "net_if_addrs", lambda: addresses)
    monkeypatch.setattr(interfaces.psutil, "net_if_stats", lambda: stats)

    collected = interfaces._psutil_interfaces(True)

    assert [info.name for info in collected] == ["Ethernet", "Ethernet 2", "Wi-Fi"]
    ethernet = collected[0]
    assert ethernet.source == "psutil"
    assert ethernet.is_up is True
    assert ethernet.mtu == 1500
    assert ethernet.speed_mbps == 1000
    assert ethernet.mac == "aa:bb:cc:dd:ee:01"
    assert {address["family"] for address in ethernet.addresses} == {"IPv4", "IPv6"}
    assert ethernet.counters["rx_bytes"] == 1024
    assert collected[2].is_up is False
    assert collected[2].speed_mbps is None


def test_psutil_interfaces_without_counters(monkeypatch: pytest.MonkeyPatch) -> None:
    addresses, stats = _psutil_fakes()
    monkeypatch.setattr(interfaces.psutil, "net_if_addrs", lambda: addresses)
    monkeypatch.setattr(interfaces.psutil, "net_if_stats", lambda: stats)

    collected = interfaces._psutil_interfaces(False)

    assert all(info.counters == {} for info in collected)


# ----------------------------------------------------------------------
# Windows specific collection
# ----------------------------------------------------------------------
def test_windows_snapshot_parses_the_powershell_document(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(interfaces.shutil, "which", lambda name: "powershell")
    monkeypatch.setattr(interfaces, "_run_command", _windows_runner(_windows_snapshot()))

    snapshot, error = interfaces._windows_snapshot()

    assert error is None
    assert len(snapshot["adapters"]) == 3
    assert len(snapshot["routes"]) == 4


def test_windows_snapshot_reports_a_missing_powershell(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(interfaces.shutil, "which", lambda name: None)
    monkeypatch.setenv("SYSTEMROOT", "/nonexistent")

    snapshot, error = interfaces._windows_snapshot()

    assert snapshot == {}
    assert error == "PowerShell is not available on this host"


def test_windows_snapshot_reports_unusable_output(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(interfaces.shutil, "which", lambda name: "powershell")
    monkeypatch.setattr(interfaces, "_run_command", lambda args, timeout=20.0: ("not json", None))

    snapshot, error = interfaces._windows_snapshot()

    assert snapshot == {}
    assert error == "PowerShell returned no usable data"


def test_windows_snapshot_reports_a_failed_command(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(interfaces.shutil, "which", lambda name: "powershell")
    monkeypatch.setattr(
        interfaces, "_run_command", lambda args, timeout=20.0: (None, "'powershell' failed: 1")
    )

    snapshot, error = interfaces._windows_snapshot()

    assert snapshot == {}
    assert error == "'powershell' failed: 1"


def test_windows_snapshot_normalises_the_sections(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(interfaces.shutil, "which", lambda name: "powershell")
    monkeypatch.setattr(
        interfaces,
        "_run_command",
        lambda args, timeout=20.0: (json.dumps({"adapters": {}, "stats": None}), None),
    )

    snapshot, error = interfaces._windows_snapshot()

    assert error is None
    assert snapshot["adapters"] == []
    assert snapshot["stats"] == []
    assert snapshot["routes"] == []
    assert snapshot["dns"] == []


def test_powershell_executable_prefers_the_path(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(interfaces.shutil, "which", lambda name: name if name == "pwsh" else None)
    assert interfaces._powershell_executable() == "pwsh"


def test_powershell_executable_falls_back_to_the_classic_shell(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        interfaces.shutil, "which", lambda name: name if name == "powershell" else None
    )
    assert interfaces._powershell_executable() == "powershell"


def test_powershell_executable_falls_back_to_the_system_root(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(interfaces.shutil, "which", lambda name: None)
    fallback = tmp_path / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    fallback.parent.mkdir(parents=True)
    fallback.write_text("", encoding="utf-8")
    monkeypatch.setenv("SYSTEMROOT", str(tmp_path))

    assert interfaces._powershell_executable() == str(fallback)


def test_powershell_executable_returns_none_without_powershell(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(interfaces.shutil, "which", lambda name: None)
    monkeypatch.setenv("SYSTEMROOT", str(tmp_path))
    assert interfaces._powershell_executable() is None


def test_normalise_adapters_reads_the_adapter_records() -> None:
    adapters = interfaces._normalise_adapters(_windows_snapshot()["adapters"])
    ethernet = adapters["Ethernet"]
    assert ethernet["description"] == "Intel(R) I219-LM"
    assert ethernet["status"] == "Up"
    assert ethernet["mac"] == "aa:bb:cc:dd:ee:01"
    assert ethernet["speed_mbps"] == 1000
    assert ethernet["virtual"] is False
    assert adapters["Ethernet 2"]["speed_mbps"] == 10
    assert adapters["Ethernet 2"]["virtual"] is True


def test_normalise_adapters_skips_records_without_a_name() -> None:
    assert interfaces._normalise_adapters([{"InterfaceDescription": "x"}]) == {}


def test_normalise_windows_counters_reads_the_statistics() -> None:
    counters = interfaces._normalise_windows_counters(_windows_snapshot()["stats"])
    assert counters["Ethernet"]["rx_bytes"] == 1024
    assert counters["Ethernet"]["tx_errors"] == 3
    assert counters["Ethernet"]["tx_dropped"] == 1


def test_normalise_windows_counters_skips_records_without_a_name() -> None:
    assert interfaces._normalise_windows_counters([{"ReceivedBytes": 1}]) == {}


def test_windows_addresses_group_the_addresses_by_alias() -> None:
    grouped = interfaces._windows_addresses(_windows_snapshot()["addresses"])
    assert grouped["Ethernet"][0]["family"] == "IPv4"
    assert grouped["Ethernet"][0]["netmask"] == "255.255.255.0"
    assert grouped["Ethernet"][0]["broadcast"] == "198.51.100.255"
    assert grouped["Ethernet"][1]["family"] == "IPv6"
    assert grouped["Ethernet"][1]["netmask"] == "64"


def test_windows_addresses_ignores_invalid_records() -> None:
    grouped = interfaces._windows_addresses(
        [
            {"InterfaceAlias": "", "IPAddress": "192.0.2.1"},
            {"InterfaceAlias": "Ethernet", "IPAddress": "not-an-ip"},
            {"InterfaceAlias": "Ethernet", "IPAddress": "192.0.2.1"},
        ]
    )
    assert list(grouped) == ["Ethernet"]
    assert grouped["Ethernet"][0]["address"] == "192.0.2.1"


def test_windows_interfaces_build_the_interface_list() -> None:
    collected = interfaces._windows_interfaces(_windows_snapshot())
    assert [info.name for info in collected] == ["Ethernet", "Ethernet 2", "Wi-Fi"]
    assert collected[0].description == "Intel(R) I219-LM"
    assert collected[0].is_up is True
    assert collected[0].speed_mbps == 1000
    assert collected[0].source == "Get-NetAdapter"
    assert collected[2].is_up is False
    assert collected[0].counters["rx_bytes"] == 1024


def test_windows_routes_normalise_the_routing_table() -> None:
    routes = interfaces._windows_routes(_windows_snapshot()["routes"])
    assert routes[0]["destination"] == "0.0.0.0/0"
    assert routes[0]["gateway"] == "198.51.100.1"
    assert routes[0]["interface"] == "Ethernet"
    assert routes[0]["metric"] == 25
    assert routes[0]["source"] == "NetMgmt"


def test_windows_routes_skip_records_without_a_destination() -> None:
    assert interfaces._windows_routes([{"NextHop": "192.0.2.1"}]) == []


def test_windows_dns_collects_the_servers() -> None:
    servers = interfaces._windows_dns(_windows_snapshot()["dns"])
    assert servers == ["198.51.100.1", "8.8.8.8", "1.1.1.1"]


def test_windows_dns_ipconfig_reads_the_fallback_output(monkeypatch: pytest.MonkeyPatch) -> None:
    output = (
        "Windows IP Configuration\n"
        "\n"
        "Ethernet adapter Ethernet:\n"
        "\n"
        "   DNS Servers . . . . . . . . . . : 198.51.100.1\n"
        "                                       8.8.8.8\n"
        "   Primary DNS Suffix  . . . . . . . :\n"
    )
    monkeypatch.setattr(interfaces, "_run_command", lambda args, timeout=20.0: (output, None))

    # The server of the header line and the server of the continuation line
    # are both collected.
    assert interfaces._windows_dns_ipconfig() == ["198.51.100.1", "8.8.8.8"]


def test_windows_dns_ipconfig_reads_the_server_of_the_header_line(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    output = "Ethernet adapter Ethernet:\n\n   DNS Servers . . . . . . . . . . : 198.51.100.1\n"
    monkeypatch.setattr(interfaces, "_run_command", lambda args, timeout=20.0: (output, None))

    # The first server of the section is printed on the header line by
    # "ipconfig /all" and has to be read from there.
    assert interfaces._windows_dns_ipconfig() == ["198.51.100.1"]


def test_windows_dns_ipconfig_without_output(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(interfaces, "_run_command", lambda args, timeout=20.0: ("", None))
    assert interfaces._windows_dns_ipconfig() == []


# ----------------------------------------------------------------------
# Linux specific collection
# ----------------------------------------------------------------------
def test_linux_interfaces_parse_the_json_output(monkeypatch: pytest.MonkeyPatch) -> None:
    output = json.dumps(
        [
            {
                "ifname": "eth0",
                "address": "aa:bb:cc:dd:ee:01",
                "mtu": 1500,
                "flags": ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"],
                "addr_info": [
                    {"family": "inet", "local": "192.0.2.5/24", "prefixlen": 24},
                    {
                        "family": "inet6",
                        "local": "fe80::1/64",
                        "prefixlen": 64,
                        "scope": "link",
                    },
                ],
            }
        ]
    )
    monkeypatch.setattr(interfaces, "_run_command", lambda args, timeout=20.0: (output, None))

    collected, warnings = interfaces._linux_interfaces(True)

    assert warnings == []
    assert len(collected) == 1
    eth0 = collected[0]
    assert eth0.name == "eth0"
    assert eth0.source == "ip -j addr"
    assert eth0.mac == "aa:bb:cc:dd:ee:01"
    assert eth0.mtu == 1500
    assert eth0.is_up is True
    assert eth0.addresses[0]["address"] == "192.0.2.5"
    assert eth0.addresses[0]["netmask"] == "255.255.255.0"
    assert eth0.addresses[0]["broadcast"] == "192.0.2.255"
    assert eth0.addresses[1]["family"] == "IPv6"
    assert eth0.addresses[1]["scope"] == "link"


def test_linux_interfaces_report_a_missing_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        interfaces, "_run_command", lambda args, timeout=20.0: (None, "'ip' is not installed")
    )

    collected, warnings = interfaces._linux_interfaces(True)

    assert collected == []
    assert warnings == ["'ip addr' could not be used: 'ip' is not installed"]


def test_linux_interfaces_skip_records_without_a_name(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        interfaces, "_run_command", lambda args, timeout=20.0: ('[{"mtu": 1500}]', None)
    )
    collected, _ = interfaces._linux_interfaces(False)
    assert collected == []


def test_linux_interfaces_ignore_malformed_address_entries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    output = json.dumps([{"ifname": "eth0", "flags": ["UP"], "addr_info": ["nonsense"]}])
    monkeypatch.setattr(interfaces, "_run_command", lambda args, timeout=20.0: (output, None))

    collected, _ = interfaces._linux_interfaces(True)

    assert collected[0].addresses == []


def test_ifconfig_interfaces_parse_the_ifconfig_output(monkeypatch: pytest.MonkeyPatch) -> None:
    output = (
        "eth0: flags=UP,BROADCAST,RUNNING>  mtu 1500\n"
        "        inet 192.0.2.5  netmask 255.255.255.0  broadcast 192.0.2.255\n"
        "        inet6 fe80::1  prefixlen 64  scopeid 0x20<link>\n"
        "        ether aa:bb:cc:dd:ee:01  txqueuelen 1000  (Ethernet)\n"
        "        mtu 1500\n"
        "        status: active\n"
        "lo: flags=LOOPBACK,UP>  mtu 65536\n"
        "        inet 127.0.0.1  netmask 255.0.0.0\n"
    )
    monkeypatch.setattr(interfaces, "_run_command", lambda args, timeout=20.0: (output, None))

    collected, warnings = interfaces._ifconfig_interfaces()

    assert warnings == []
    assert [info.name for info in collected] == ["eth0", "lo"]
    eth0 = collected[0]
    assert eth0.source == "ifconfig"
    assert eth0.is_up is True
    assert eth0.mtu == 1500
    assert eth0.mac == "aa:bb:cc:dd:ee:01"
    assert eth0.addresses[0]["address"] == "192.0.2.5"
    assert eth0.addresses[0]["prefix_length"] == 24
    assert eth0.addresses[1]["family"] == "IPv6"
    assert eth0.addresses[1]["netmask"] == "64"
    assert collected[1].name == "lo"


def test_ifconfig_interfaces_reads_the_mtu_of_the_header_line(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    output = "eth0: flags=UP,BROADCAST,RUNNING>  mtu 1500\n"
    monkeypatch.setattr(interfaces, "_run_command", lambda args, timeout=20.0: (output, None))

    collected, _ = interfaces._ifconfig_interfaces()

    # "ifconfig" prints the MTU on the header line of the adapter, so it has
    # to be read from there.
    assert collected[0].mtu == 1500


def test_ifconfig_interfaces_report_a_missing_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        interfaces, "_run_command", lambda args, timeout=20.0: (None, "'ifconfig' is not installed")
    )
    collected, warnings = interfaces._ifconfig_interfaces()
    assert collected == []
    assert warnings == ["'ifconfig' could not be used: 'ifconfig' is not installed"]


def test_ifconfig_interfaces_ignore_lines_without_an_interface(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    output = "        inet 192.0.2.5  netmask 255.255.255.0\n\n"
    monkeypatch.setattr(interfaces, "_run_command", lambda args, timeout=20.0: (output, None))

    collected, warnings = interfaces._ifconfig_interfaces()

    assert collected == []
    assert warnings == []


def test_linux_descriptions_read_the_uevent(fake_files: dict[str, str]) -> None:
    fake_files["/sys/class/net/eth0/device/uevent"] = "DRIVER=ixgbe\nMODALIAS=pci:v00000800\n"
    assert interfaces._linux_descriptions(["eth0", "eth1"]) == {"eth0": "ixgbe"}


def test_linux_routes_read_both_families(monkeypatch: pytest.MonkeyPatch) -> None:
    def runner(args: list[str], timeout: float = 20.0) -> tuple[str | None, str | None]:
        if args[:3] == ["ip", "-j", "-6"]:
            return json.dumps([{"dst": "default", "gateway": "fe80::1", "dev": "eth0"}]), None
        return (
            json.dumps(
                [
                    {"dst": "default", "gateway": "192.0.2.1", "dev": "eth0", "metric": 100},
                    {"dst": "192.0.2.0/24", "dev": "eth0"},
                ]
            ),
            None,
        )

    monkeypatch.setattr(interfaces, "_run_command", runner)

    routes, warnings = interfaces._linux_routes()

    assert warnings == []
    assert routes[0]["destination"] == "0.0.0.0/0"
    assert routes[0]["gateway"] == "192.0.2.1"
    assert routes[0]["interface"] == "eth0"
    assert routes[0]["metric"] == 100
    assert routes[1]["destination"] == "192.0.2.0/24"
    assert routes[2]["destination"] == "::/0"


def test_linux_routes_report_a_missing_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        interfaces, "_run_command", lambda args, timeout=20.0: (None, "'ip' is not installed")
    )
    routes, warnings = interfaces._linux_routes()
    assert routes == []
    assert len(warnings) == 2


def test_linux_routes_skip_records_without_a_destination(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        interfaces, "_run_command", lambda args, timeout=20.0: ('[{"dev": "eth0"}]', None)
    )
    routes, warnings = interfaces._linux_routes()
    assert routes == []
    assert warnings == []


def test_netstat_routes_parse_the_routing_table(monkeypatch: pytest.MonkeyPatch) -> None:
    output = (
        "Kernel IP routing table\n"
        "Destination        Gateway            Flags        RefCnt      Use Iface\n"
        "0.0.0.0            192.0.2.1          UG           0           0 eth0\n"
        "198.51.100.0        255.255.255.0     198.51.100.254 eth0         35\n"
    )
    monkeypatch.setattr(interfaces, "_run_command", lambda args, timeout=20.0: (output, None))

    routes, warnings = interfaces._netstat_routes()

    assert warnings == []
    assert routes[0]["destination"] == "0.0.0.0"
    assert routes[0]["gateway"] == "192.0.2.1"
    assert routes[0]["interface"] == "eth0"
    assert routes[0]["source"] == "netstat"
    assert routes[1]["destination"] == "198.51.100.0/24"
    assert routes[1]["metric"] == 35


def test_netstat_routes_report_a_missing_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        interfaces, "_run_command", lambda args, timeout=20.0: (None, "'netstat' is not installed")
    )
    routes, warnings = interfaces._netstat_routes()
    assert routes == []
    assert warnings == ["'netstat' could not be used: 'netstat' is not installed"]


def test_linux_dns_reads_the_resolv_conf(fake_files: dict[str, str]) -> None:
    fake_files["/etc/resolv.conf"] = "nameserver 198.51.100.1\nnameserver 8.8.8.8\nsearch local\n"
    assert interfaces._linux_dns() == ["198.51.100.1", "8.8.8.8"]


def test_linux_dns_falls_back_to_resolvectl(
    fake_files: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        interfaces, "_run_command", lambda args, timeout=20.0: ("198.51.100.1 8.8.8.8", None)
    )
    assert interfaces._linux_dns() == ["198.51.100.1", "8.8.8.8"]


# ----------------------------------------------------------------------
# routes, gateway and findings
# ----------------------------------------------------------------------
def test_default_routes_find_every_default_destination() -> None:
    routes = [
        {"destination": "0.0.0.0/0", "gateway": "192.0.2.1"},
        {"destination": "default", "gateway": "192.0.2.2"},
        {"destination": "::/0", "gateway": "fe80::1"},
        {"destination": "192.0.2.0/24", "gateway": ""},
    ]
    assert len(interfaces._default_routes(routes)) == 3


def test_default_gateway_returns_the_first_usable_gateway() -> None:
    routes = [
        {"destination": "0.0.0.0/0", "gateway": "0.0.0.0"},
        {"destination": "0.0.0.0/0", "gateway": "192.0.2.1"},
        {"destination": "0.0.0.0/0", "gateway": "192.0.2.2"},
    ]
    assert interfaces._default_gateway(routes) == "192.0.2.1"
    assert interfaces._default_gateway([]) is None


def test_duplicate_addresses_find_the_shared_addresses() -> None:
    first = interfaces.InterfaceInfo(
        name="Ethernet",
        addresses=[{"address": "198.51.100.10"}, {"address": "127.0.0.1"}],
    )
    second = interfaces.InterfaceInfo(
        name="Ethernet 2",
        addresses=[{"address": "198.51.100.10"}, {"address": "fe80::1"}],
    )
    duplicates = interfaces._duplicate_addresses([first, second])
    assert duplicates == {"198.51.100.10": ["Ethernet", "Ethernet 2"]}


def test_is_uncritical_address_ignores_loopback_and_link_local() -> None:
    assert interfaces._is_uncritical_address("127.0.0.1")
    assert interfaces._is_uncritical_address("fe80::1")
    assert interfaces._is_uncritical_address("not-an-ip")
    assert not interfaces._is_uncritical_address("198.51.100.10")


def test_is_virtual_adapter_detects_virtual_adapters() -> None:
    virtual = interfaces.InterfaceInfo(name="Ethernet 2", description="Hyper-V Virtual Adapter")
    plain = interfaces.InterfaceInfo(name="Ethernet", description="Intel(R) I219-LM")
    assert interfaces._is_virtual_adapter(virtual, {"virtual": True})
    assert interfaces._is_virtual_adapter(virtual, {"virtual": False})
    assert not interfaces._is_virtual_adapter(plain, {"virtual": False})


def test_gateway_in_local_network_checks_the_membership() -> None:
    info = interfaces.InterfaceInfo(
        name="Ethernet",
        addresses=[{"address": "198.51.100.10", "netmask": "255.255.255.0"}],
    )
    assert interfaces._gateway_in_local_network("198.51.100.1", [info])
    assert not interfaces._gateway_in_local_network("192.0.2.1", [info])
    assert not interfaces._gateway_in_local_network("broken", [info])


def test_gateway_in_local_network_ignores_broken_masks() -> None:
    info = interfaces.InterfaceInfo(
        name="Ethernet",
        addresses=[
            {"address": "198.51.100.10", "netmask": "broken"},
            {"address": "198.51.100.10"},
        ],
    )
    assert not interfaces._gateway_in_local_network("198.51.100.1", [info])


def test_interface_findings_report_every_problem() -> None:
    info = interfaces.InterfaceInfo(
        name="Ethernet",
        description="Intel NIC",
        is_up=True,
        speed_mbps=10,
        counters={"rx_errors": 1, "tx_dropped": 2},
        addresses=[{"address": "198.51.100.10"}],
    )
    duplicates = {"198.51.100.10": ["Ethernet", "Ethernet 2"]}

    findings = interfaces._interface_findings(info, {}, duplicates, "Ethernet")

    messages = [item["message"] for item in findings]
    assert any("also configured on the interface(s) Ethernet 2" in item for item in messages)
    assert any("below the 100 Mbit/s threshold" in item for item in messages)
    assert any("report 1 error(s)" in item for item in messages)
    assert any("report 2 dropped packet(s)" in item for item in messages)


def test_interface_findings_report_a_down_interface_with_an_address() -> None:
    info = interfaces.InterfaceInfo(
        name="Wi-Fi", is_up=False, addresses=[{"address": "198.51.100.5"}]
    )
    findings = interfaces._interface_findings(info, {}, {}, None)
    assert findings[0]["level"] == "warning"
    assert "DOWN but still owns the address(es) 198.51.100.5" in findings[0]["message"]


def test_interface_findings_report_a_secondary_uplink() -> None:
    info = interfaces.InterfaceInfo(
        name="Ethernet 2", is_up=True, addresses=[{"address": "198.51.100.5"}]
    )
    findings = interfaces._interface_findings(info, {}, {}, "Ethernet")
    assert findings[0]["level"] == "info"
    assert "secondary uplink" in findings[0]["message"]


def test_interface_findings_ignore_a_slow_loopback() -> None:
    info = interfaces.InterfaceInfo(
        name="lo", is_up=True, speed_mbps=1, addresses=[{"address": "127.0.0.1"}]
    )
    assert interfaces._interface_findings(info, {}, {}, None) == []


def test_gateway_findings_report_a_missing_gateway() -> None:
    findings = interfaces._gateway_findings([{"destination": "192.0.2.0/24"}], [], None)
    assert findings[0]["level"] == "warning"
    assert "No default gateway is configured" in findings[0]["message"]


def test_gateway_findings_report_a_missing_routing_table() -> None:
    findings = interfaces._gateway_findings([], [], None)
    assert "Neither a routing table nor a default gateway" in findings[0]["message"]


def test_gateway_findings_report_several_default_routes() -> None:
    routes = [
        {"destination": "0.0.0.0/0", "gateway": "192.0.2.1", "interface": "eth0"},
        {"destination": "0.0.0.0/0", "gateway": "192.0.2.2", "interface": "eth1"},
    ]
    findings = interfaces._gateway_findings(routes, [], "192.0.2.1")
    assert any("2 IPv4 default routes are configured" in item["message"] for item in findings)


def test_gateway_findings_report_a_down_default_interface() -> None:
    routes = [{"destination": "0.0.0.0/0", "gateway": "192.0.2.1", "interface": "eth0"}]
    info = interfaces.InterfaceInfo(name="eth0", is_up=False)
    findings = interfaces._gateway_findings(routes, [info], "192.0.2.1")
    assert any("which is DOWN" in item["message"] for item in findings)


def test_gateway_findings_report_a_foreign_gateway() -> None:
    routes = [{"destination": "0.0.0.0/0", "gateway": "203.0.113.1", "interface": "eth0"}]
    findings = interfaces._gateway_findings(routes, [], "203.0.113.1")
    assert any("not part of any locally configured network" in item["message"] for item in findings)


def test_gateway_findings_ignore_routes_without_an_interface() -> None:
    routes = [{"destination": "0.0.0.0/0", "gateway": "192.0.2.1"}]
    findings = interfaces._gateway_findings(routes, [], "192.0.2.1")
    assert all("which is DOWN" not in item["message"] for item in findings)


def test_enrich_interfaces_fills_the_missing_values() -> None:
    info = interfaces.InterfaceInfo(name="Ethernet")
    adapters = {
        "Ethernet": {
            "description": "Intel(R) I219-LM",
            "mac": "aa:bb:cc:dd:ee:01",
            "speed_mbps": 1000,
            "status": "Up",
        }
    }
    snapshot = {
        "addresses": [
            {"InterfaceAlias": "Ethernet", "IPAddress": "198.51.100.10", "PrefixLength": 24}
        ],
        "stats": [{"Name": "Ethernet", "ReceivedBytes": 10}],
    }

    interfaces._enrich_interfaces([info], adapters, snapshot)

    assert info.description == "Intel(R) I219-LM"
    assert info.mac == "aa:bb:cc:dd:ee:01"
    assert info.speed_mbps == 1000
    assert info.is_up is True
    assert info.counters["rx_bytes"] == 10
    assert info.addresses[0]["address"] == "198.51.100.10"


# ----------------------------------------------------------------------
# public entry point
# ----------------------------------------------------------------------
def test_analyze_interfaces_reads_the_windows_configuration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    addresses, stats = _psutil_fakes()
    monkeypatch.setattr(interfaces.platform, "system", lambda: "Windows")
    monkeypatch.setattr(interfaces.socket, "gethostname", lambda: "win-host")
    monkeypatch.setattr(interfaces.shutil, "which", lambda name: "powershell")
    monkeypatch.setattr(interfaces.psutil, "net_if_addrs", lambda: addresses)
    monkeypatch.setattr(interfaces.psutil, "net_if_stats", lambda: stats)
    monkeypatch.setattr(interfaces, "_run_command", _windows_runner(_windows_snapshot()))

    report, result = interfaces.analyze_interfaces()

    assert report.hostname == "win-host"
    assert report.platform == "Windows"
    assert [info.name for info in report.interfaces] == ["Ethernet", "Ethernet 2", "Wi-Fi"]

    ethernet = report.interfaces[0]
    assert ethernet.description == "Intel(R) I219-LM"
    assert ethernet.mac == "aa:bb:cc:dd:ee:01"
    assert ethernet.is_up is True
    assert ethernet.mtu == 1500
    assert ethernet.speed_mbps == 1000
    assert ethernet.source == "psutil"
    assert {address["family"] for address in ethernet.addresses} == {"IPv4", "IPv6"}

    assert report.default_gateway == "198.51.100.1"
    assert report.dns_servers == ["198.51.100.1", "8.8.8.8", "1.1.1.1"]
    assert len(report.routes) == 4
    assert report.warnings == []

    assert result.summary["interface_count"] == 3
    assert result.summary["up_count"] == 2
    assert result.summary["down_count"] == 1
    assert result.summary["default_gateway"] == "198.51.100.1"
    assert result.summary["route_count"] == 4
    assert result.summary["warning_count"] == 0

    checks = {check.name: check for check in result.checks}
    assert set(checks) == {
        "Ethernet",
        "Ethernet 2",
        "Wi-Fi",
        "Default gateway",
        "DNS configuration",
        "Routing table",
    }
    assert checks["Ethernet"].status is Status.WARNING
    assert checks["Ethernet"].severity is Severity.WARNING
    assert checks["Ethernet"].recommendation == (
        "Check the cabling, the switch port and the driver of this interface."
    )
    assert checks["Wi-Fi"].status is Status.WARNING
    assert checks["Default gateway"].status is Status.WARNING
    assert checks["Default gateway"].confidence.value == "confirmed"
    assert checks["DNS configuration"].status is Status.OK
    assert checks["DNS configuration"].recommendation is None
    assert checks["Routing table"].status is Status.OK
    assert result.error is None


def test_analyze_interfaces_reports_the_duplicate_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    addresses, stats = _psutil_fakes()
    monkeypatch.setattr(interfaces.platform, "system", lambda: "Windows")
    monkeypatch.setattr(interfaces.socket, "gethostname", lambda: "win-host")
    monkeypatch.setattr(interfaces.shutil, "which", lambda name: "powershell")
    monkeypatch.setattr(interfaces.psutil, "net_if_addrs", lambda: addresses)
    monkeypatch.setattr(interfaces.psutil, "net_if_stats", lambda: stats)
    monkeypatch.setattr(interfaces, "_run_command", _windows_runner(_windows_snapshot()))

    _, result = interfaces.analyze_interfaces()

    checks = {check.name: check for check in result.checks}
    issues = checks["Ethernet"].details["issues"]
    assert any("198.51.100.10 is also configured" in issue for issue in issues)
    assert checks["Ethernet 2"].details["notes"]
    assert any("virtualisation adapter" in note for note in checks["Ethernet 2"].details["notes"])


def test_analyze_interfaces_reads_the_linux_configuration(
    monkeypatch: pytest.MonkeyPatch, fake_files: dict[str, str]
) -> None:
    fake_files["/sys/class/net/eth0/device/uevent"] = "DRIVER=ixgbe\n"
    fake_files["/etc/resolv.conf"] = "nameserver 198.51.100.1\n"

    def runner(args: list[str], timeout: float = 20.0) -> tuple[str | None, str | None]:
        if args[:3] == ["ip", "-j", "addr"]:
            return (
                json.dumps(
                    [
                        {
                            "ifname": "eth0",
                            "address": "aa:bb:cc:dd:ee:01",
                            "mtu": 1500,
                            "flags": ["UP", "LOWER_UP"],
                            "addr_info": [
                                {
                                    "family": "inet",
                                    "local": "192.0.2.5/24",
                                    "prefixlen": 24,
                                }
                            ],
                        }
                    ]
                ),
                None,
            )
        if args[:3] == ["ip", "-j", "-6"]:
            return json.dumps([{"dst": "default", "gateway": "fe80::1", "dev": "eth0"}]), None
        if args[:3] == ["ip", "-j", "route"]:
            return (
                json.dumps([{"dst": "default", "gateway": "192.0.2.1", "dev": "eth0"}]),
                None,
            )
        return None, f"'{args[0]}' is not installed"

    monkeypatch.setattr(interfaces.platform, "system", lambda: "Linux")
    monkeypatch.setattr(interfaces.socket, "gethostname", lambda: "linux-host")
    monkeypatch.setattr(interfaces.psutil, "net_if_addrs", lambda: {})
    monkeypatch.setattr(interfaces.psutil, "net_if_stats", lambda: {})
    monkeypatch.setattr(interfaces, "_run_command", runner)

    report, result = interfaces.analyze_interfaces()

    assert report.platform == "Linux"
    assert [info.name for info in report.interfaces] == ["eth0"]
    # The driver name that "_linux_descriptions()" reads from the uevent file
    # is the description of the interface.
    assert report.interfaces[0].description == "ixgbe"
    assert set(interfaces._adapter_details("Linux", {}, report.interfaces)) == {"eth0"}
    assert report.interfaces[0].is_up is True
    assert report.default_gateway == "192.0.2.1"
    assert report.dns_servers == ["198.51.100.1"]

    checks = {check.name: check for check in result.checks}
    assert checks["eth0"].status is Status.OK
    assert checks["eth0"].severity is Severity.INFO
    assert checks["eth0"].recommendation is None
    assert checks["Default gateway"].status is Status.OK
    assert checks["DNS configuration"].status is Status.OK
    assert result.summary["interface_count"] == 1
    assert result.summary["up_count"] == 1


def test_analyze_interfaces_without_any_information(
    monkeypatch: pytest.MonkeyPatch, fake_files: dict[str, str]
) -> None:
    monkeypatch.setattr(interfaces.platform, "system", lambda: "Linux")
    monkeypatch.setattr(interfaces.socket, "gethostname", lambda: "empty-host")
    monkeypatch.setattr(interfaces.psutil, "net_if_addrs", lambda: {})
    monkeypatch.setattr(interfaces.psutil, "net_if_stats", lambda: {})
    monkeypatch.setattr(
        interfaces,
        "_run_command",
        lambda args, timeout=20.0: (None, f"'{args[0]}' is not installed"),
    )
    # The resolver configuration is read from a file on Linux. The file must
    # be missing as well, otherwise the test would depend on the host.
    assert "/etc/resolv.conf" not in fake_files

    report, result = interfaces.analyze_interfaces()

    assert report.interfaces == []
    assert result.error == "No network interface information could be collected on this platform."
    assert any("No interface information" in warning for warning in report.warnings)
    assert any("No routing table" in warning for warning in report.warnings)
    assert any("No DNS server" in warning for warning in report.warnings)

    checks = {check.name: check for check in result.checks}
    assert checks["Default gateway"].status is Status.WARNING
    assert checks["Default gateway"].severity is Severity.WARNING
    assert checks["Default gateway"].confidence.value == "likely"
    assert checks["DNS configuration"].status is Status.WARNING
    assert checks["DNS configuration"].recommendation == "Configure at least one DNS server."
    assert checks["Routing table"].status is Status.WARNING


def test_analyze_interfaces_reports_an_incomplete_windows_snapshot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(interfaces.platform, "system", lambda: "Windows")
    monkeypatch.setattr(interfaces.socket, "gethostname", lambda: "win-host")
    monkeypatch.setattr(interfaces.shutil, "which", lambda name: None)
    monkeypatch.setenv("SYSTEMROOT", "/nonexistent")
    monkeypatch.setattr(interfaces.psutil, "net_if_addrs", lambda: {})
    monkeypatch.setattr(interfaces.psutil, "net_if_stats", lambda: {})
    monkeypatch.setattr(
        interfaces,
        "_run_command",
        lambda args, timeout=20.0: (None, f"'{args[0]}' is not installed"),
    )

    report, result = interfaces.analyze_interfaces()

    assert any("The Windows configuration was incomplete" in warning for warning in report.warnings)
    assert result.error is not None

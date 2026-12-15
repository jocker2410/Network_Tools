#   File:       interfaces.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Network interface analyzer.

The module collects the local network configuration - interfaces, addresses,
counters, the routing table and the DNS configuration - and evaluates it.

The findings are the ones an administrator hits first in a connectivity
problem: an interface that is down while it still owns an address, the same
address configured on two interfaces, a missing or unreachable default gateway,
an adapter that quietly steals the traffic and an interface whose counters
report errors or drops.

``psutil`` is used whenever it is installed. Everything ``psutil`` cannot
deliver on a given platform (adapter descriptions, link speed, counters, the
routing table, the DNS servers) is read from the native tools of the operating
system. When a tool is missing the report says so instead of failing, because
a partial answer is far more useful than no answer at all.
"""

from __future__ import annotations

import ipaddress
import json
import os
import platform
import shutil
import socket
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from network_tools.core.logging import get_logger
from network_tools.core.models import CheckResult, Confidence, Severity, Status, ToolResult
from network_tools.core.utils import format_bytes

try:  # pragma: no cover - import guard
    import psutil

    PSUTIL_AVAILABLE = True
except ImportError:  # pragma: no cover - fallback path
    PSUTIL_AVAILABLE = False

__all__ = [
    "InterfaceInfo",
    "InterfacesReport",
    "analyze_interfaces",
]

LOGGER = get_logger(__name__)

#: A non loopback link below this speed is reported as a finding.
LOW_SPEED_MBPS = 100

#: Interface names that denote a loopback adapter.
LOOPBACK_NAMES = frozenset({"lo", "lo0", "loopback"})

#: Fragments that identify a virtual, container or tunnel adapter.
VIRTUAL_MARKERS = (
    "vmware",
    "virtualbox",
    "vethernet",
    "hyper-v",
    "docker",
    "wsl",
    "virbr",
    "vnet",
    "tunnel",
    "loopback pseudo",
    "bluetooth",
    "teredo",
    "isatap",
    "npcap",
    "wintun",
    "zerotier",
    "tailscale",
    "openvpn",
    "wireguard",
    "anyconnect",
    "softether",
    "miniport",
    "tap-",
)

#: A single PowerShell call collects everything Windows knows about the host.
WINDOWS_SNAPSHOT_SCRIPT = (
    "$ErrorActionPreference='SilentlyContinue';"
    "$adapters=@(Get-NetAdapter | Select-Object Name,InterfaceDescription,Status,"
    "MacAddress,LinkSpeed,Virtual,HardwareInterface);"
    "$stats=@(Get-NetAdapterStatistics | Select-Object Name,ReceivedBytes,SentBytes,"
    "ReceivedPackets,SentPackets,ReceivedPacketErrors,ReceivedDiscardedPackets,"
    "OutboundPacketErrors,OutboundDiscardedPackets);"
    "$addresses=@(Get-NetIPAddress | Select-Object InterfaceAlias,IPAddress,PrefixLength);"
    "$routes=@(Get-NetRoute -PolicyStore ActiveStore | Select-Object DestinationPrefix,"
    "NextHop,InterfaceAlias,RouteMetric,Protocol);"
    "$dns=@(Get-DnsClientServerAddress | Select-Object InterfaceAlias,ServerAddresses);"
    "[PSCustomObject]@{adapters=$adapters;stats=$stats;addresses=$addresses;"
    "routes=$routes;dns=$dns} | ConvertTo-Json -Depth 5 -Compress"
)


@dataclass(slots=True)
class InterfaceInfo:
    """One network interface and its configuration."""

    name: str = ""
    description: str = ""
    mac: str = ""
    addresses: list[dict[str, Any]] = field(default_factory=list)
    mtu: int | None = None
    speed_mbps: int | None = None
    is_up: bool = False
    counters: dict[str, Any] = field(default_factory=dict)
    source: str = ""


@dataclass(slots=True)
class InterfacesReport:
    """Structured result of one interface analysis."""

    hostname: str = ""
    platform: str = ""
    interfaces: list[InterfaceInfo] = field(default_factory=list)
    routes: list[dict[str, Any]] = field(default_factory=list)
    dns_servers: list[str] = field(default_factory=list)
    default_gateway: str | None = None
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON serialisable representation."""
        return {
            "hostname": self.hostname,
            "platform": self.platform,
            "interfaces": [asdict(interface) for interface in self.interfaces],
            "routes": self.routes,
            "dns_servers": self.dns_servers,
            "default_gateway": self.default_gateway,
            "warnings": self.warnings,
        }


# ----------------------------------------------------------------------
# generic helpers
# ----------------------------------------------------------------------
def _run_command(args: list[str], timeout: float = 20.0) -> tuple[str | None, str | None]:
    """Execute ``args`` and return ``(stdout, error)`` without ever raising."""
    try:
        completed = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return None, f"'{args[0]}' is not installed"
    except subprocess.TimeoutExpired:
        return None, f"'{args[0]}' did not answer within {timeout:g}s"
    except OSError as exc:
        return None, f"'{args[0]}' could not be executed: {exc}"
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        return None, f"'{args[0]}' failed: {detail or completed.returncode}"
    return completed.stdout, None


def _json_records(text: str) -> list[dict[str, Any]]:
    """Parse a JSON document that contains a list of objects."""
    try:
        document = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return []
    if isinstance(document, dict):
        return [document]
    if isinstance(document, list):
        return [item for item in document if isinstance(item, dict)]
    return []


def _as_int(value: Any) -> int | None:
    """Return ``value`` as an integer or ``None`` when it is not numeric."""
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _is_ip(text: str) -> bool:
    """Return ``True`` when ``text`` is an IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _normalise_mac(text: str) -> str:
    """Return a MAC address in the canonical lower case colon notation."""
    value = text.strip().replace("-", ":").replace(".", ":").lower()
    if not value:
        return ""
    parts = [part for part in value.split(":") if part]
    if len(parts) == 6 and all(len(part) == 2 for part in parts):
        return ":".join(parts)
    return value


def _parse_link_speed(text: str) -> int | None:
    """Parse a human readable link speed such as ``1 Gbps`` into Mbit/s."""
    value = text.strip().lower()
    if not value:
        return None
    number = ""
    unit = ""
    for char in value:
        if char.isdigit() or char == ".":
            number += char
        elif char.isalpha():
            unit = char
            break
    try:
        amount = float(number)
    except ValueError:
        return None
    if unit.startswith("g"):
        return int(amount * 1000)
    if unit.startswith("k"):
        return int(amount / 1000)
    if amount <= 0:
        return None
    return int(amount)


def _prefix_length(is_v6: bool, netmask: Any) -> int | None:
    """Return the prefix length that belongs to an address mask."""
    if netmask is None or netmask == "":
        return None
    if isinstance(netmask, int):
        return netmask if is_v6 else bin(netmask).count("1")
    text = str(netmask).strip()
    if is_v6:
        try:
            return int(text)
        except ValueError:
            return None
    try:
        return sum(bin(int(part)).count("1") for part in text.split("."))
    except ValueError:
        return None


def _netmask_from_prefix(prefix: int, is_v6: bool) -> str:
    """Return the mask notation that belongs to a prefix length."""
    if is_v6:
        return str(prefix)
    try:
        return str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask)
    except ValueError:
        return ""


def _ipv4_broadcast(address: str, netmask: Any) -> str | None:
    """Compute the broadcast address of the IPv4 network an address belongs to."""
    if not address or netmask is None:
        return None
    try:
        network = ipaddress.IPv4Network(f"{address}/{netmask}", strict=False)
    except (ValueError, TypeError):
        return None
    return str(network.broadcast_address)


def _is_loopback_interface(name: str) -> bool:
    """Return ``True`` when the interface name denotes a loopback adapter."""
    lowered = name.strip().lower()
    return lowered in LOOPBACK_NAMES or "loopback" in lowered


# ----------------------------------------------------------------------
# interface collection
# ----------------------------------------------------------------------
def _psutil_address(entry: Any) -> dict[str, Any]:
    """Convert one ``psutil`` address into a serialisable dictionary."""
    is_v6 = getattr(entry, "family", None) == socket.AF_INET6
    address = str(getattr(entry, "address", "") or "")
    netmask = getattr(entry, "netmask", None)
    prefix = _prefix_length(is_v6, netmask)
    broadcast = getattr(entry, "broadcast", None)
    if not is_v6:
        computed = _ipv4_broadcast(address, netmask)
        if computed:
            broadcast = computed
    return {
        "family": "IPv6" if is_v6 else "IPv4",
        "address": address,
        "netmask": "" if netmask is None else str(netmask),
        "prefix_length": prefix,
        "broadcast": "" if not broadcast else str(broadcast),
        "scope": str(getattr(entry, "scope_id", "") or ""),
    }


def _psutil_counters(stat: Any) -> dict[str, Any]:
    """Extract the byte, packet, error and drop counters of an interface."""
    mapping = {
        "rx_bytes": "bytes_recv",
        "tx_bytes": "bytes_sent",
        "rx_packets": "packets",
        "tx_packets": "packets",
        "rx_errors": "errin",
        "tx_errors": "errout",
        "rx_dropped": "dropin",
        "tx_dropped": "dropout",
    }
    counters: dict[str, Any] = {}
    for key, attribute in mapping.items():
        value = _as_int(getattr(stat, attribute, None))
        if value is not None:
            counters[key] = value
    return counters


def _psutil_interfaces(include_counters: bool) -> list[InterfaceInfo]:
    """Collect every interface with ``psutil``."""
    interfaces: list[InterfaceInfo] = []
    addresses: dict[str, list[Any]] = psutil.net_if_addrs()
    stats: dict[str, Any] = psutil.net_if_stats()
    for name in sorted(set(addresses) | set(stats)):
        info = InterfaceInfo(name=str(name), source="psutil")
        for entry in addresses.get(name, []):
            family = getattr(entry, "family", None)
            if family == psutil.AF_LINK:
                info.mac = _normalise_mac(str(getattr(entry, "address", "") or ""))
            elif family in (socket.AF_INET, socket.AF_INET6):
                info.addresses.append(_psutil_address(entry))
        stat = stats.get(name)
        if stat is not None:
            info.is_up = bool(getattr(stat, "isup", False))
            info.mtu = _as_int(getattr(stat, "mtu", None)) or None
            speed = _as_int(getattr(stat, "speed", None)) or 0
            info.speed_mbps = speed if speed > 0 else None
            if include_counters:
                info.counters = _psutil_counters(stat)
        interfaces.append(info)
    return interfaces


def _windows_snapshot() -> tuple[dict[str, Any], str | None]:
    """Read adapters, counters, addresses, routes and DNS from Windows."""
    executable = _powershell_executable()
    if executable is None:
        return {}, "PowerShell is not available on this host"
    stdout, error = _run_command(
        [executable, "-NoProfile", "-NonInteractive", "-Command", WINDOWS_SNAPSHOT_SCRIPT],
        timeout=45.0,
    )
    if stdout is None:
        return {}, error
    document = _json_records(stdout)
    if not document:
        return {}, "PowerShell returned no usable data"
    snapshot = document[0]
    for key in ("adapters", "stats", "addresses", "routes", "dns"):
        if not isinstance(snapshot.get(key), list):
            snapshot[key] = []
    return snapshot, None


def _powershell_executable() -> str | None:
    """Return the PowerShell executable that is available on this host."""
    for candidate in ("powershell", "pwsh"):
        if shutil.which(candidate):
            return candidate
    system_root = os.environ.get("SYSTEMROOT", r"C:\Windows")
    fallback = Path(system_root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    if fallback.exists():
        return str(fallback)
    return None


def _normalise_adapters(records: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Normalise the Windows adapter records into a lookup table."""
    adapters: dict[str, dict[str, Any]] = {}
    for record in records:
        name = str(record.get("Name") or "")
        if not name:
            continue
        adapters[name] = {
            "description": str(record.get("InterfaceDescription") or ""),
            "status": str(record.get("Status") or ""),
            "mac": _normalise_mac(str(record.get("MacAddress") or "")),
            "speed_mbps": _parse_link_speed(str(record.get("LinkSpeed") or "")),
            "virtual": bool(record.get("Virtual")),
            "hardware": bool(record.get("HardwareInterface")),
        }
    return adapters


def _normalise_windows_counters(records: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Normalise the Windows adapter statistics into a lookup table."""
    counters: dict[str, dict[str, Any]] = {}
    mapping = {
        "rx_bytes": "ReceivedBytes",
        "tx_bytes": "SentBytes",
        "rx_packets": "ReceivedPackets",
        "tx_packets": "SentPackets",
        "rx_errors": "ReceivedPacketErrors",
        "tx_errors": "OutboundPacketErrors",
        "rx_dropped": "ReceivedDiscardedPackets",
        "tx_dropped": "OutboundDiscardedPackets",
    }
    for record in records:
        name = str(record.get("Name") or "")
        if not name:
            continue
        values: dict[str, Any] = {}
        for key, attribute in mapping.items():
            value = _as_int(record.get(attribute))
            if value is not None:
                values[key] = value
        counters[name] = values
    return counters


def _windows_addresses(records: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Group the Windows IP addresses by interface alias."""
    grouped: dict[str, list[dict[str, Any]]] = {}
    for record in records:
        alias = str(record.get("InterfaceAlias") or "")
        address = str(record.get("IPAddress") or "")
        if not alias or not address:
            continue
        address = address.split("%", 1)[0]
        if not _is_ip(address):
            continue
        is_v6 = ":" in address
        prefix = _as_int(record.get("PrefixLength"))
        netmask = _netmask_from_prefix(prefix, is_v6) if prefix is not None else ""
        broadcast = ""
        if not is_v6 and prefix is not None:
            broadcast = _ipv4_broadcast(address, netmask) or ""
        grouped.setdefault(alias, []).append(
            {
                "family": "IPv6" if is_v6 else "IPv4",
                "address": address,
                "netmask": netmask,
                "prefix_length": prefix,
                "broadcast": broadcast,
                "scope": "",
            }
        )
    return grouped


def _linux_interfaces(include_counters: bool) -> tuple[list[InterfaceInfo], list[str]]:
    """Collect the interfaces with ``ip -j addr``."""
    stdout, error = _run_command(["ip", "-j", "addr"], timeout=20.0)
    if stdout is None:
        return [], [f"'ip addr' could not be used: {error}"]
    interfaces: list[InterfaceInfo] = []
    for record in _json_records(stdout):
        name = str(record.get("ifname") or "")
        if not name:
            continue
        info = InterfaceInfo(name=name, source="ip -j addr")
        info.mac = _normalise_mac(str(record.get("address") or ""))
        info.mtu = _as_int(record.get("mtu"))
        flags = [str(flag) for flag in record.get("flags") or []]
        info.is_up = "UP" in flags
        for entry in record.get("addr_info") or []:
            if not isinstance(entry, dict):
                continue
            family = str(entry.get("family") or "")
            is_v6 = family == "inet6"
            address = str(entry.get("local") or "").split("/", 1)[0]
            prefix = _as_int(entry.get("prefixlen"))
            netmask = _netmask_from_prefix(prefix, is_v6) if prefix is not None else ""
            broadcast = ""
            if not is_v6 and prefix is not None:
                broadcast = _ipv4_broadcast(address, netmask) or ""
            info.addresses.append(
                {
                    "family": "IPv6" if is_v6 else "IPv4",
                    "address": address,
                    "netmask": netmask,
                    "prefix_length": prefix,
                    "broadcast": broadcast,
                    "scope": str(entry.get("scope") or ""),
                }
            )
        interfaces.append(info)
    if not include_counters:
        return interfaces, []
    return interfaces, []


def _ifconfig_interfaces() -> tuple[list[InterfaceInfo], list[str]]:
    """Parse ``ifconfig`` when neither ``psutil`` nor ``ip`` are available."""
    stdout, error = _run_command(["ifconfig"], timeout=20.0)
    if stdout is None:
        return [], [f"'ifconfig' could not be used: {error}"]
    interfaces: list[InterfaceInfo] = []
    current: InterfaceInfo | None = None
    for raw_line in stdout.splitlines():
        line = raw_line.rstrip()
        if not line.strip():
            continue
        if not line.startswith((" ", "\t")) and ":" in line:
            name = line.split(":", 1)[0].strip()
            current = InterfaceInfo(name=name, source="ifconfig")
            interfaces.append(current)
            if "flags=" in line:
                flags = line.split("flags=", 1)[1].split(">", 1)[0].upper()
                current.is_up = "UP" in flags.split(",")
            # The MTU stands in the header line of the adapter.
            if " mtu " in line:
                current.mtu = _as_int(line.split(" mtu ", 1)[1].split()[0])
            continue
        if current is None:
            continue
        parts = line.split()
        if parts[0] in ("inet", "inet6"):
            is_v6 = parts[0] == "inet6"
            address = parts[1] if len(parts) > 1 else ""
            netmask = ""
            prefix: int | None = None
            broadcast = ""
            for index, token in enumerate(parts):
                if index + 1 >= len(parts):
                    break
                if token == "netmask":
                    netmask = parts[index + 1]
                elif token == "prefixlen":
                    prefix = _as_int(parts[index + 1])
                elif token == "broadcast":
                    broadcast = parts[index + 1]
            if prefix is None:
                prefix = _prefix_length(is_v6, netmask)
            current.addresses.append(
                {
                    "family": "IPv6" if is_v6 else "IPv4",
                    "address": address,
                    "netmask": netmask or _netmask_from_prefix(prefix, is_v6)
                    if prefix is not None
                    else "",
                    "prefix_length": prefix,
                    "broadcast": broadcast,
                    "scope": "",
                }
            )
        elif parts[0] == "ether" and len(parts) > 1:
            current.mac = _normalise_mac(parts[1])
        elif parts[0] == "mtu" and len(parts) > 1:
            current.mtu = _as_int(parts[1])
        elif parts[0] == "status:" and len(parts) > 1:
            current.is_up = parts[1].strip().lower() == "active"
    return interfaces, []


def _linux_descriptions(names: list[str]) -> dict[str, str]:
    """Read the driver name of every Linux interface as a description."""
    descriptions: dict[str, str] = {}
    for name in names:
        uevent = Path("/sys/class/net") / name / "device" / "uevent"
        try:
            text = uevent.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            if line.startswith("DRIVER="):
                descriptions[name] = line.split("=", 1)[1].strip()
                break
    return descriptions


# ----------------------------------------------------------------------
# routes, DNS and the default gateway
# ----------------------------------------------------------------------
def _windows_routes(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Normalise the Windows routing table."""
    routes: list[dict[str, Any]] = []
    for record in records:
        destination = str(record.get("DestinationPrefix") or "")
        if not destination:
            continue
        routes.append(
            {
                "destination": destination,
                "gateway": str(record.get("NextHop") or ""),
                "interface": str(record.get("InterfaceAlias") or ""),
                "metric": _as_int(record.get("RouteMetric")),
                "source": str(record.get("Protocol") or ""),
            }
        )
    return routes


def _linux_routes() -> tuple[list[dict[str, Any]], list[str]]:
    """Read the routing table with ``ip -j route``."""
    routes: list[dict[str, Any]] = []
    warnings: list[str] = []
    for family, args in (("IPv4", ["ip", "-j", "route"]), ("IPv6", ["ip", "-j", "-6", "route"])):
        stdout, error = _run_command(args, timeout=20.0)
        if stdout is None:
            warnings.append(f"'{args[0]}' could not be used: {error}")
            continue
        for record in _json_records(stdout):
            destination = str(record.get("dst") or "")
            if destination == "default":
                destination = "0.0.0.0/0" if family == "IPv4" else "::/0"
            if not destination:
                continue
            routes.append(
                {
                    "destination": destination,
                    "gateway": str(record.get("gateway") or ""),
                    "interface": str(record.get("dev") or ""),
                    "metric": _as_int(record.get("metric")),
                    "source": str(record.get("protocol") or ""),
                }
            )
    return routes, warnings


def _netstat_routes() -> tuple[list[dict[str, Any]], list[str]]:
    """Read the routing table with ``netstat -rn`` as a last resort."""
    stdout, error = _run_command(["netstat", "-rn"], timeout=25.0)
    if stdout is None:
        return [], [f"'netstat' could not be used: {error}"]
    routes: list[dict[str, Any]] = []
    for line in stdout.splitlines():
        parts = line.split()
        if len(parts) < 4 or not _is_ip(parts[0]):
            continue
        if len(parts) == 5 and _is_ip(parts[1]) and _is_ip(parts[2]):
            destination = f"{parts[0]}/{_prefix_length(False, parts[1]) or 0}"
            gateway = parts[2]
            interface = parts[3]
            metric = _as_int(parts[4])
        else:
            destination = parts[0]
            gateway = parts[1]
            interface = parts[-1]
            metric = None
        routes.append(
            {
                "destination": destination,
                "gateway": gateway,
                "interface": interface,
                "metric": metric,
                "source": "netstat",
            }
        )
    return routes, []


def _windows_dns(records: list[dict[str, Any]]) -> list[str]:
    """Collect the DNS servers from the Windows configuration."""
    servers: list[str] = []
    for record in records:
        raw = record.get("ServerAddresses")
        values = raw if isinstance(raw, list) else [raw] if raw else []
        for value in values:
            text = str(value).strip()
            if text and text not in servers:
                servers.append(text)
    return servers


def _windows_dns_ipconfig() -> list[str]:
    """Collect the DNS servers from ``ipconfig /all`` as a last resort."""
    stdout, _ = _run_command(["ipconfig", "/all"], timeout=30.0)
    servers: list[str] = []
    if not stdout:
        return servers
    collecting = False
    for line in stdout.splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("dns servers"):
            collecting = True
            # The first server stands in the header line itself, behind the
            # colon. It must not be dropped.
            _, _, remainder = stripped.partition(":")
            candidate = remainder.strip()
            if candidate and _is_ip(candidate) and candidate not in servers:
                servers.append(candidate)
            continue
        if not collecting:
            continue
        if not stripped:
            collecting = False
            continue
        if _is_ip(stripped):
            if stripped not in servers:
                servers.append(stripped)
            continue
        collecting = False
    return servers


def _linux_dns() -> list[str]:
    """Collect the DNS servers from ``/etc/resolv.conf``."""
    servers: list[str] = []
    try:
        text = Path("/etc/resolv.conf").read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("nameserver"):
            parts = stripped.split()
            if len(parts) > 1 and parts[1] not in servers:
                servers.append(parts[1])
    if servers:
        return servers
    stdout, _ = _run_command(["resolvectl", "dns"], timeout=15.0)
    if stdout:
        for token in stdout.replace(":", " ").split():
            if _is_ip(token) and token not in servers:
                servers.append(token)
    return servers


def _default_routes(routes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return every route that points to the default destination."""
    defaults: list[dict[str, Any]] = []
    for route in routes:
        destination = str(route.get("destination") or "").strip()
        base = destination.split("/", 1)[0]
        if destination in ("default", "0.0.0.0/0", "::/0") or base in ("0.0.0.0", "::"):
            defaults.append(route)
    return defaults


def _default_gateway(routes: list[dict[str, Any]]) -> str | None:
    """Return the gateway of the default route, if the host has one."""
    for route in _default_routes(routes):
        gateway = str(route.get("gateway") or "")
        if gateway and gateway not in ("0.0.0.0", "::"):
            return gateway
    return None


# ----------------------------------------------------------------------
# findings
# ----------------------------------------------------------------------
def _duplicate_addresses(interfaces: list[InterfaceInfo]) -> dict[str, list[str]]:
    """Return the addresses that are configured on more than one interface."""
    owners: dict[str, list[str]] = {}
    for info in interfaces:
        for address in info.addresses:
            value = str(address.get("address") or "")
            if not value or _is_uncritical_address(value):
                continue
            owners.setdefault(value, []).append(info.name)
    return {address: names for address, names in owners.items() if len(names) > 1}


def _is_uncritical_address(address: str) -> bool:
    """Return ``True`` for addresses that may legitimately exist twice."""
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return True
    if parsed.is_loopback:
        return True
    return parsed.is_link_local


def _is_virtual_adapter(info: InterfaceInfo, adapter: dict[str, Any]) -> bool:
    """Return ``True`` when the adapter looks like a virtual or secondary one."""
    if adapter.get("virtual") is True:
        return True
    haystack = f"{info.name} {info.description}".lower()
    return any(marker in haystack for marker in VIRTUAL_MARKERS)


def _gateway_in_local_network(gateway: str, interfaces: list[InterfaceInfo]) -> bool:
    """Return ``True`` when the gateway is part of a locally configured network."""
    try:
        parsed = ipaddress.ip_address(gateway)
    except ValueError:
        return False
    for info in interfaces:
        for address in info.addresses:
            value = str(address.get("address") or "")
            netmask = str(address.get("netmask") or "")
            if not value or not netmask:
                continue
            try:
                if parsed in ipaddress.ip_network(f"{value}/{netmask}", strict=False):
                    return True
            except ValueError:
                continue
    return False


def _interface_findings(
    info: InterfaceInfo,
    adapter: dict[str, Any],
    duplicates: dict[str, list[str]],
    default_interface: str | None,
) -> list[dict[str, str]]:
    """Return the findings of a single interface."""
    findings: list[dict[str, str]] = []
    addresses = [str(address.get("address") or "") for address in info.addresses]
    if not info.is_up and addresses:
        findings.append(
            {
                "level": "warning",
                "message": (
                    f"The interface is DOWN but still owns the address(es) {', '.join(addresses)}."
                ),
            }
        )
    for address in addresses:
        others = [name for name in duplicates.get(address, []) if name != info.name]
        if others:
            findings.append(
                {
                    "level": "warning",
                    "message": (
                        f"The address {address} is also configured on the interface(s) "
                        f"{', '.join(others)}."
                    ),
                }
            )
    if (
        info.speed_mbps is not None
        and info.speed_mbps < LOW_SPEED_MBPS
        and not _is_loopback_interface(info.name)
    ):
        findings.append(
            {
                "level": "warning",
                "message": (
                    f"The link speed is {info.speed_mbps} Mbit/s, below the "
                    f"{LOW_SPEED_MBPS} Mbit/s threshold."
                ),
            }
        )
    errors = (_as_int(info.counters.get("rx_errors")) or 0) + (
        _as_int(info.counters.get("tx_errors")) or 0
    )
    drops = (_as_int(info.counters.get("rx_dropped")) or 0) + (
        _as_int(info.counters.get("tx_dropped")) or 0
    )
    if errors:
        findings.append(
            {
                "level": "warning",
                "message": f"The interface counters report {errors} error(s).",
            }
        )
    if drops:
        findings.append(
            {
                "level": "warning",
                "message": f"The interface counters report {drops} dropped packet(s).",
            }
        )
    if _is_virtual_adapter(info, adapter):
        findings.append(
            {
                "level": "info",
                "message": "A secondary or virtualisation adapter is present on this host.",
            }
        )
    elif (
        default_interface
        and info.is_up
        and addresses
        and info.name != default_interface
        and not _is_loopback_interface(info.name)
    ):
        findings.append(
            {
                "level": "info",
                "message": (
                    "The interface is up and owns an address but is not used by the "
                    "default route; it is a secondary uplink."
                ),
            }
        )
    return findings


def _gateway_findings(
    routes: list[dict[str, Any]],
    interfaces: list[InterfaceInfo],
    default_gateway: str | None,
) -> list[dict[str, str]]:
    """Return the findings that belong to the default gateway."""
    findings: list[dict[str, str]] = []
    defaults = _default_routes(routes)
    if default_gateway is None:
        if routes:
            findings.append(
                {
                    "level": "warning",
                    "message": (
                        "No default gateway is configured, the host can only reach the "
                        "directly connected networks."
                    ),
                }
            )
        else:
            findings.append(
                {
                    "level": "warning",
                    "message": (
                        "Neither a routing table nor a default gateway could be read on this host."
                    ),
                }
            )
        return findings
    families: dict[str, list[str]] = {}
    for route in defaults:
        destination = str(route.get("destination") or "")
        family = "IPv6" if ":" in destination else "IPv4"
        families.setdefault(family, []).append(str(route.get("gateway") or ""))
    for family, gateways in families.items():
        unique = sorted({gateway for gateway in gateways if gateway})
        if len(unique) > 1:
            findings.append(
                {
                    "level": "warning",
                    "message": (
                        f"{len(unique)} {family} default routes are configured "
                        f"({', '.join(unique)}); the traffic can leave through different "
                        "gateways."
                    ),
                }
            )
    for route in defaults:
        interface = str(route.get("interface") or "")
        if not interface:
            continue
        for info in interfaces:
            if info.name != interface:
                continue
            if not info.is_up:
                findings.append(
                    {
                        "level": "warning",
                        "message": (
                            f"The default route uses the interface '{interface}', which is DOWN."
                        ),
                    }
                )
    if not _gateway_in_local_network(default_gateway, interfaces):
        findings.append(
            {
                "level": "warning",
                "message": (
                    f"The default gateway {default_gateway} is not part of any locally "
                    "configured network."
                ),
            }
        )
    return findings


# ----------------------------------------------------------------------
# public entry point
# ----------------------------------------------------------------------
def analyze_interfaces(include_counters: bool = True) -> tuple[InterfacesReport, ToolResult]:
    """Analyse the local interfaces, the routing table and the DNS configuration.

    Parameters
    ----------
    include_counters:
        Collect the byte, packet, error and drop counters of every interface.

    Returns
    -------
    tuple[InterfacesReport, ToolResult]:
        The structured report and the common result envelope.
    """
    system = platform.system()
    hostname = socket.gethostname()
    report = InterfacesReport(hostname=hostname, platform=system)

    snapshot: dict[str, Any] = {}
    if system == "Windows":
        snapshot, snapshot_error = _windows_snapshot()
        if snapshot_error:
            report.warnings.append(f"The Windows configuration was incomplete: {snapshot_error}")

    interfaces, warnings = _collect_interfaces(include_counters, system, snapshot)
    report.warnings.extend(warnings)
    report.interfaces = interfaces

    adapters = _adapter_details(system, snapshot, interfaces)
    routes, warnings = _collect_routes(system, snapshot)
    report.warnings.extend(warnings)
    report.routes = routes

    dns_servers, warnings = _collect_dns_servers(system, snapshot)
    report.warnings.extend(warnings)
    report.dns_servers = dns_servers

    report.default_gateway = _default_gateway(routes)
    _enrich_interfaces(interfaces, adapters, snapshot)

    result = ToolResult(tool="interfaces", target=hostname)
    _add_interface_checks(result, interfaces, adapters, report.default_gateway, routes)
    _add_gateway_check(result, routes, interfaces, report.default_gateway)
    _add_dns_check(result, dns_servers)
    _add_routing_check(result, routes)

    up_count = sum(1 for info in interfaces if info.is_up)
    result.summary = {
        "interface_count": len(interfaces),
        "up_count": up_count,
        "down_count": len(interfaces) - up_count,
        "default_gateway": report.default_gateway,
        "dns_servers": list(dns_servers),
        "route_count": len(routes),
        "warning_count": len(report.warnings),
    }
    result.data = report.to_dict()
    if not interfaces:
        result.error = "No network interface information could be collected on this platform."
    return report, result


def _collect_interfaces(
    include_counters: bool,
    system: str,
    snapshot: dict[str, Any],
) -> tuple[list[InterfaceInfo], list[str]]:
    """Collect the interfaces with the best available source."""
    warnings: list[str] = []
    interfaces: list[InterfaceInfo] = []
    if PSUTIL_AVAILABLE:
        interfaces = _psutil_interfaces(include_counters)
    if not interfaces and system == "Windows":
        interfaces = _windows_interfaces(snapshot)
    if not interfaces and system != "Windows":
        interfaces, warnings = _linux_interfaces(include_counters)
    if not interfaces:
        interfaces, fallback_warnings = _ifconfig_interfaces()
        warnings.extend(fallback_warnings)
    if not interfaces:
        warnings.append("No interface information could be collected on this platform.")
    return interfaces, warnings


def _windows_interfaces(snapshot: dict[str, Any]) -> list[InterfaceInfo]:
    """Build the interfaces from the Windows configuration."""
    adapters = _normalise_adapters(list(snapshot.get("adapters") or []))
    counters = _normalise_windows_counters(list(snapshot.get("stats") or []))
    addresses = _windows_addresses(list(snapshot.get("addresses") or []))
    interfaces: list[InterfaceInfo] = []
    for name, adapter in adapters.items():
        info = InterfaceInfo(name=name, source="Get-NetAdapter")
        info.description = str(adapter.get("description") or "")
        info.mac = str(adapter.get("mac") or "")
        info.is_up = str(adapter.get("status") or "").lower() == "up"
        info.speed_mbps = adapter.get("speed_mbps")
        info.counters = counters.get(name, {})
        info.addresses = addresses.get(name, [])
        interfaces.append(info)
    return interfaces


def _adapter_details(
    system: str,
    snapshot: dict[str, Any],
    interfaces: list[InterfaceInfo],
) -> dict[str, dict[str, Any]]:
    """Return the platform specific details of every adapter."""
    if system == "Windows":
        return _normalise_adapters(list(snapshot.get("adapters") or []))
    return {
        name: {"description": description, "virtual": False}
        for name, description in _linux_descriptions([info.name for info in interfaces]).items()
    }


def _enrich_interfaces(
    interfaces: list[InterfaceInfo],
    adapters: dict[str, dict[str, Any]],
    snapshot: dict[str, Any],
) -> None:
    """Fill the gaps of the interface data with the platform details."""
    windows_addresses = _windows_addresses(list(snapshot.get("addresses") or []))
    for info in interfaces:
        adapter = adapters.get(info.name)
        if adapter:
            if not info.description:
                info.description = str(adapter.get("description") or "")
            if not info.mac:
                info.mac = str(adapter.get("mac") or "")
            if info.speed_mbps is None:
                info.speed_mbps = adapter.get("speed_mbps")
            status = str(adapter.get("status") or "")
            if status and status.lower() == "up":
                info.is_up = True
        if not info.counters:
            counters = _normalise_windows_counters(list(snapshot.get("stats") or []))
            info.counters = counters.get(info.name, {})
        if not info.addresses and windows_addresses:
            info.addresses = windows_addresses.get(info.name, [])
        for address in info.addresses:
            if address.get("prefix_length") is not None:
                continue
            for known in windows_addresses.get(info.name, []):
                if known.get("address") == address.get("address"):
                    address["prefix_length"] = known.get("prefix_length")
                    address["netmask"] = known.get("netmask")
                    address["broadcast"] = known.get("broadcast")
                    break


def _collect_routes(
    system: str,
    snapshot: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[str]]:
    """Collect the local routing table."""
    warnings: list[str] = []
    routes: list[dict[str, Any]] = []
    if system == "Windows":
        routes = _windows_routes(list(snapshot.get("routes") or []))
        if not routes:
            warnings.append("The Windows routing table could not be read.")
    else:
        routes, route_warnings = _linux_routes()
        warnings.extend(route_warnings)
    if not routes:
        routes, fallback_warnings = _netstat_routes()
        warnings.extend(fallback_warnings)
    if not routes:
        warnings.append("No routing table could be read on this platform.")
    return routes, warnings


def _collect_dns_servers(
    system: str,
    snapshot: dict[str, Any],
) -> tuple[list[str], list[str]]:
    """Collect the configured DNS servers."""
    warnings: list[str] = []
    servers: list[str] = []
    if system == "Windows":
        servers = _windows_dns(list(snapshot.get("dns") or []))
        if not servers:
            servers = _windows_dns_ipconfig()
    else:
        servers = _linux_dns()
    if not servers:
        warnings.append("No DNS server could be read on this platform.")
    return servers, warnings


def _add_interface_checks(
    result: ToolResult,
    interfaces: list[InterfaceInfo],
    adapters: dict[str, dict[str, Any]],
    default_gateway: str | None,
    routes: list[dict[str, Any]],
) -> None:
    """Add one check per interface."""
    duplicates = _duplicate_addresses(interfaces)
    default_interface = ""
    for route in _default_routes(routes):
        if str(route.get("gateway") or "") == (default_gateway or ""):
            default_interface = str(route.get("interface") or "")
            break
    for info in interfaces:
        adapter = adapters.get(info.name, {})
        findings = _interface_findings(info, adapter, duplicates, default_interface or None)
        warnings = [item for item in findings if item["level"] == "warning"]
        notes = [item for item in findings if item["level"] != "warning"]
        parts = ["up" if info.is_up else "down"]
        if info.addresses:
            parts.append(f"{len(info.addresses)} address(es)")
        if info.speed_mbps:
            parts.append(f"{info.speed_mbps} Mbit/s")
        if info.mtu:
            parts.append(f"MTU {info.mtu}")
        label = info.description or info.name
        message = f"{label} is {'/'.join(parts)}."
        if info.counters.get("rx_bytes") is not None and info.counters.get("tx_bytes") is not None:
            message += (
                f" Traffic {format_bytes(info.counters['rx_bytes'])} in / "
                f"{format_bytes(info.counters['tx_bytes'])} out."
            )
        if findings:
            message += " " + " ".join(item["message"] for item in findings)
        result.add(
            CheckResult(
                name=info.name,
                status=Status.WARNING if warnings else Status.OK,
                severity=Severity.WARNING if warnings else Severity.INFO,
                message=message,
                details={
                    "description": info.description,
                    "mac": info.mac,
                    "mtu": info.mtu,
                    "speed_mbps": info.speed_mbps,
                    "is_up": info.is_up,
                    "addresses": info.addresses,
                    "counters": info.counters,
                    "source": info.source,
                    "issues": [item["message"] for item in findings],
                    "notes": [item["message"] for item in notes],
                },
                recommendation=(
                    "Check the cabling, the switch port and the driver of this interface."
                    if warnings
                    else None
                ),
            )
        )


def _add_gateway_check(
    result: ToolResult,
    routes: list[dict[str, Any]],
    interfaces: list[InterfaceInfo],
    default_gateway: str | None,
) -> None:
    """Add the check for the default gateway."""
    findings = _gateway_findings(routes, interfaces, default_gateway)
    warnings = [item for item in findings if item["level"] == "warning"]
    if default_gateway:
        message = f"The default gateway is {default_gateway}."
    else:
        message = "No default gateway is configured on this host."
    if findings:
        message += " " + " ".join(item["message"] for item in findings)
    result.add(
        CheckResult(
            name="Default gateway",
            status=Status.WARNING if warnings else Status.OK,
            severity=Severity.WARNING if warnings else Severity.INFO,
            message=message,
            confidence=Confidence.CONFIRMED if default_gateway else Confidence.LIKELY,
            details={
                "default_gateway": default_gateway,
                "default_routes": _default_routes(routes),
                "issues": [item["message"] for item in findings],
            },
            recommendation=(
                None
                if default_gateway and not warnings
                else "Verify the gateway address and the route to the next hop."
            ),
        )
    )


def _add_dns_check(result: ToolResult, dns_servers: list[str]) -> None:
    """Add the check for the DNS configuration."""
    if dns_servers:
        message = f"{len(dns_servers)} DNS server(s) configured: {', '.join(dns_servers)}."
        status = Status.OK
        severity = Severity.INFO
    else:
        message = "No DNS server is configured on this host."
        status = Status.WARNING
        severity = Severity.INFO
    result.add(
        CheckResult(
            name="DNS configuration",
            status=status,
            severity=severity,
            message=message,
            details={"dns_servers": dns_servers},
            recommendation=None if dns_servers else "Configure at least one DNS server.",
        )
    )


def _add_routing_check(result: ToolResult, routes: list[dict[str, Any]]) -> None:
    """Add the check for the local routing table."""
    if routes:
        message = f"The local routing table contains {len(routes)} route(s)."
        status = Status.OK
        severity = Severity.INFO
    else:
        message = "The routing table is empty or could not be read."
        status = Status.WARNING
        severity = Severity.INFO
    result.add(
        CheckResult(
            name="Routing table",
            status=status,
            severity=severity,
            message=message,
            details={"routes": routes},
        )
    )

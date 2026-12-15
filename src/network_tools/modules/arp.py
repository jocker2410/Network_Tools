#   File:       arp.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""ARP / neighbour monitor.

The module reads the neighbour table of the host and compares it with a
persisted state so that new devices, MAC changes and vanished devices can be
detected over time.

Three defects of the legacy script that this module replaces are fixed here:

* A host that disappears was never reported, because the state was rebuilt
  from the current table on every cycle without keeping the previous one.
* The state was overwritten on every cycle, so the history of a device was
  lost after a single run.
* A corrupted state file was treated like an empty table, which made every
  host look new. It is now reported as an error and the run is marked as
  "first run / state rebuilt".

Only resolved unicast neighbours are evaluated. Multicast groups, broadcast
addresses and entries without a hardware address are noise for a security
relevant device inventory and are therefore filtered out.
"""

from __future__ import annotations

import ipaddress
import json
import os
import platform
import socket
import subprocess
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from network_tools.core.logging import get_logger
from network_tools.core.models import CheckResult, Confidence, Severity, Status, ToolResult
from network_tools.core.utils import utc_now

try:  # pragma: no cover - import guard
    import psutil

    PSUTIL_AVAILABLE = True
except ImportError:  # pragma: no cover - fallback path
    PSUTIL_AVAILABLE = False

__all__ = [
    "NeighborEntry",
    "NeighborsReport",
    "analyze_neighbors",
]

LOGGER = get_logger(__name__)

#: The state format version that this module writes.
STATE_VERSION = 1

#: The neighbour states that Linux and Windows use.
NEIGHBOR_STATES = (
    "REACHABLE",
    "STALE",
    "DELAY",
    "PROBE",
    "INCOMPLETE",
    "NOARP",
    "FAILED",
    "PERMANENT",
    "EXPIRED",
    "UNREACHABLE",
)

#: The MAC address that marks an unresolved neighbour.
ZERO_MAC = "00:00:00:00:00:00"


@dataclass(slots=True)
class NeighborEntry:
    """One neighbour of the local host."""

    ip: str = ""
    mac: str = ""
    interface: str = ""
    state: str = ""
    hostname: str = ""
    first_seen: str | None = None
    last_seen: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON serialisable representation."""
        return asdict(self)


@dataclass(slots=True)
class NeighborsReport:
    """Structured result of one neighbour analysis."""

    entries: list[NeighborEntry] = field(default_factory=list)
    new_hosts: list[dict[str, Any]] = field(default_factory=list)
    changed_macs: list[dict[str, Any]] = field(default_factory=list)
    disappeared: list[dict[str, Any]] = field(default_factory=list)
    state_file: str | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON serialisable representation."""
        return {
            "entries": [entry.to_dict() for entry in self.entries],
            "new_hosts": self.new_hosts,
            "changed_macs": self.changed_macs,
            "disappeared": self.disappeared,
            "state_file": self.state_file,
            "error": self.error,
        }


# ----------------------------------------------------------------------
# helpers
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


def _is_ipv4(address: str) -> bool:
    """Return ``True`` when ``address`` is an IPv4 address."""
    try:
        ipaddress.IPv4Address(address)
    except ValueError:
        return False
    return True


def _is_ip(address: str) -> bool:
    """Return ``True`` when ``address`` is an IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(address)
    except ValueError:
        return False
    return True


def _is_mac(text: str) -> bool:
    """Return ``True`` when ``text`` looks like a hardware address."""
    value = text.strip().replace("-", ":").replace(".", ":").lower()
    parts = value.split(":")
    if len(parts) != 6:
        return False
    return all(
        len(part) == 2 and all(char in "0123456789abcdef" for char in part) for part in parts
    )


def _normalise_mac(text: str) -> str:
    """Return a hardware address in the canonical lower case colon notation."""
    value = text.strip().replace("-", ":").replace(".", ":").lower()
    parts = [part for part in value.split(":") if part]
    if len(parts) == 6 and all(len(part) == 2 for part in parts):
        return ":".join(parts)
    return ""


def _is_special_address(address: str) -> bool:
    """Return ``True`` for addresses that never denote a single device."""
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return True
    if parsed.is_multicast or parsed.is_unspecified or parsed.is_loopback:
        return True
    return bool(parsed.is_reserved)


def _is_multicast_mac(mac: str) -> bool:
    """Return ``True`` for broadcast and multicast hardware addresses.

    The lowest bit of the first octet marks a multicast address, therefore
    every unicast hardware address starts with an even octet.
    """
    if not mac:
        return True
    first = mac.split(":")[0]
    try:
        value = int(first, 16)
    except ValueError:
        return True
    return bool(value & 1)


def _local_interface_map() -> dict[str, str]:
    """Map the local IP addresses to the names of the interfaces."""
    mapping: dict[str, str] = {}
    if not PSUTIL_AVAILABLE:
        return mapping
    try:
        addresses = psutil.net_if_addrs()
    except OSError:  # pragma: no cover - defensive
        return mapping
    for name, entries in addresses.items():
        for entry in entries:
            family = getattr(entry, "family", None)
            if family not in (socket.AF_INET, socket.AF_INET6):
                continue
            address = str(getattr(entry, "address", "") or "").split("%", 1)[0]
            if address:
                mapping.setdefault(address, str(name))
    return mapping


# ----------------------------------------------------------------------
# platform tables
# ----------------------------------------------------------------------
def _parse_arp_a(text: str, interface_map: dict[str, str]) -> list[dict[str, str]]:
    """Parse the output of the Windows ``arp -a`` command."""
    entries: list[dict[str, str]] = []
    interface = ""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith("interface:"):
            parts = stripped.split()
            if len(parts) > 1:
                interface = interface_map.get(parts[1], parts[1])
            continue
        parts = stripped.split()
        if len(parts) < 2 or not _is_ipv4(parts[0]):
            continue
        mac = ""
        state = ""
        for token in parts[1:]:
            if _is_mac(token):
                mac = _normalise_mac(token)
            elif token.lower() in ("incomplete", "invalid"):
                continue
            elif not state:
                state = token.lower()
        entries.append({"ip": parts[0], "mac": mac, "interface": interface, "state": state})
    return entries


def _parse_netsh_neighbors(text: str) -> list[dict[str, str]]:
    """Parse the output of ``netsh interface ipv6 show neighbors``."""
    entries: list[dict[str, str]] = []
    interface = ""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith("interface "):
            parts = stripped.split(":", 1)
            if len(parts) > 1:
                interface = parts[1].strip()
            continue
        parts = stripped.split()
        if len(parts) < 2 or not _is_ip(parts[0]) or _is_ipv4(parts[0]):
            continue
        mac = ""
        state = ""
        for token in parts[1:]:
            if _is_mac(token):
                mac = _normalise_mac(token)
            elif not state and token.upper() in NEIGHBOR_STATES:
                # The scope column ("link", "global", "site") can stand in
                # front of the state when the physical address is missing.
                state = token.upper()
        entries.append({"ip": parts[0], "mac": mac, "interface": interface, "state": state})
    return entries


def _parse_ip_neigh(text: str) -> list[dict[str, str]]:
    """Parse the output of the Linux ``ip neigh show`` command."""
    entries: list[dict[str, str]] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2 or not _is_ip(parts[0]):
            continue
        interface = ""
        mac = ""
        state = ""
        for index, token in enumerate(parts):
            if token == "dev" and index + 1 < len(parts):
                interface = parts[index + 1]
            elif token == "lladdr" and index + 1 < len(parts):
                mac = _normalise_mac(parts[index + 1])
            elif token.upper() in NEIGHBOR_STATES:
                state = token.upper()
        entries.append({"ip": parts[0], "mac": mac, "interface": interface, "state": state})
    return entries


def _parse_arp_n(text: str) -> list[dict[str, str]]:
    """Parse the output of the Linux ``arp -n`` command."""
    entries: list[dict[str, str]] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3 or not _is_ipv4(parts[0]):
            continue
        mac = _normalise_mac(parts[2]) if _is_mac(parts[2]) else ""
        interface = parts[-1] if len(parts) > 3 else ""
        state = ""
        for token in parts[3:]:
            if token.upper() in NEIGHBOR_STATES:
                state = token.upper()
        entries.append({"ip": parts[0], "mac": mac, "interface": interface, "state": state})
    return entries


def _collect_neighbors(system: str) -> tuple[list[dict[str, str]], list[str]]:
    """Read the neighbour table of the host with the native tools."""
    warnings: list[str] = []
    entries: list[dict[str, str]] = []
    if system == "Windows":
        interface_map = _local_interface_map()
        stdout, error = _run_command(["arp", "-a"], timeout=25.0)
        if stdout is None:
            warnings.append(f"'arp -a' could not be used: {error}")
        else:
            entries.extend(_parse_arp_a(stdout, interface_map))
        stdout, error = _run_command(
            ["netsh", "interface", "ipv6", "show", "neighbors"], timeout=25.0
        )
        if stdout is None:
            warnings.append(f"'netsh' could not be used: {error}")
        else:
            entries.extend(_parse_netsh_neighbors(stdout))
    else:
        stdout, error = _run_command(["ip", "neigh", "show"], timeout=25.0)
        if stdout is None:
            warnings.append(f"'ip neigh show' could not be used: {error}")
            stdout, error = _run_command(["arp", "-n"], timeout=25.0)
            if stdout is None:
                warnings.append(f"'arp -n' could not be used: {error}")
            else:
                entries.extend(_parse_arp_n(stdout))
        else:
            entries.extend(_parse_ip_neigh(stdout))
    return entries, warnings


def _usable_entries(entries: list[dict[str, str]]) -> list[dict[str, str]]:
    """Keep the resolved unicast neighbours and drop every other row."""
    usable: list[dict[str, str]] = []
    seen: set[str] = set()
    for entry in entries:
        address = entry.get("ip", "")
        mac = entry.get("mac", "")
        if not address or address in seen:
            continue
        if _is_special_address(address):
            continue
        if not mac or mac == ZERO_MAC or _is_multicast_mac(mac):
            continue
        seen.add(address)
        usable.append(entry)
    return usable


# ----------------------------------------------------------------------
# host name resolution
# ----------------------------------------------------------------------
def _safe_fqdn(address: str) -> str:
    """Resolve the host name of an address and swallow every failure."""
    try:
        hostname = socket.getfqdn(address)
    except (OSError, UnicodeError):
        return ""
    if not hostname or hostname == address:
        return ""
    return hostname


def _resolve_hostnames(addresses: list[str], timeout: float = 1.5) -> dict[str, str]:
    """Resolve the host names of the neighbours with a short overall timeout."""
    results: dict[str, str] = {}
    if not addresses:
        return results
    pending = list(addresses)
    lock = threading.Lock()

    def worker() -> None:
        while True:
            with lock:
                if not pending:
                    return
                address = pending.pop()
            hostname = _safe_fqdn(address)
            if hostname:
                with lock:
                    results[address] = hostname

    threads = [
        threading.Thread(target=worker, daemon=True, name="arp-resolve")
        for _ in range(min(8, len(addresses)))
    ]
    for thread in threads:
        thread.start()
    deadline = time.monotonic() + timeout
    for thread in threads:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        thread.join(remaining)
    return results


# ----------------------------------------------------------------------
# persisted state
# ----------------------------------------------------------------------
def _load_state(path: Path) -> tuple[dict[str, Any], str, str | None]:
    """Load the persisted state and report a corrupted file explicitly.

    Returns the state document, a status (``missing``, ``ok``, ``corrupted``
    or ``unreadable``) and an error message for the broken cases.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}, "missing", None
    except OSError as exc:
        return {}, "unreadable", f"The state file '{path}' could not be read: {exc}"
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        return (
            {},
            "corrupted",
            (
                f"The state file '{path}' contains invalid JSON: {exc}. "
                "The baseline was rebuilt, this run is treated as a first run."
            ),
        )
    if not isinstance(document, dict):
        return (
            {},
            "corrupted",
            (
                f"The state file '{path}' is corrupted: a JSON object was expected. "
                "The baseline was rebuilt, this run is treated as a first run."
            ),
        )
    hosts = document.get("hosts")
    if hosts is not None and not isinstance(hosts, dict):
        return (
            {},
            "corrupted",
            (
                f"The state file '{path}' is corrupted: the 'hosts' section is invalid. "
                "The baseline was rebuilt, this run is treated as a first run."
            ),
        )
    return document, "ok", None


def _write_state(path: Path, document: dict[str, Any]) -> str | None:
    """Write the state document atomically and return an error message."""
    temporary = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    try:
        if path.parent and not path.parent.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
        with temporary.open("w", encoding="utf-8") as handle:
            json.dump(document, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except OSError as exc:
        try:
            if temporary.exists():
                temporary.unlink()
        except OSError:  # pragma: no cover - defensive
            pass
        return f"The state file '{path}' could not be written: {exc}"
    return None


def _compare(
    previous: dict[str, Any],
    current: dict[str, NeighborEntry],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Compare the current table with the persisted state."""
    new_hosts: list[dict[str, Any]] = []
    changed_macs: list[dict[str, Any]] = []
    disappeared: list[dict[str, Any]] = []
    hosts = previous.get("hosts")
    known_hosts = hosts if isinstance(hosts, dict) else {}
    for address, entry in current.items():
        known = known_hosts.get(address)
        if not isinstance(known, dict):
            new_hosts.append(
                {
                    "ip": address,
                    "mac": entry.mac,
                    "interface": entry.interface,
                    "hostname": entry.hostname,
                    "state": entry.state,
                    "detected_at": entry.last_seen,
                }
            )
            continue
        old_mac = str(known.get("mac") or "")
        if old_mac and entry.mac and old_mac.lower() != entry.mac.lower():
            changed_macs.append(
                {
                    "ip": address,
                    "old_mac": old_mac,
                    "new_mac": entry.mac,
                    "interface": entry.interface,
                    "hostname": entry.hostname,
                    "state": entry.state,
                    "first_seen": known.get("first_seen"),
                    "detected_at": entry.last_seen,
                }
            )
    for address, known in known_hosts.items():
        if not isinstance(known, dict) or not known.get("present"):
            continue
        if address in current:
            continue
        disappeared.append(
            {
                "ip": address,
                "mac": known.get("mac"),
                "interface": known.get("interface"),
                "hostname": known.get("hostname"),
                "state": known.get("state"),
                "last_seen": known.get("last_seen"),
                "first_seen": known.get("first_seen"),
            }
        )
    return new_hosts, changed_macs, disappeared


def _update_state(
    previous: dict[str, Any],
    current: dict[str, NeighborEntry],
    timestamp: str,
) -> dict[str, Any]:
    """Merge the current table into the persisted state."""
    hosts: dict[str, Any] = {}
    known_hosts = previous.get("hosts")
    if isinstance(known_hosts, dict):
        for address, known in known_hosts.items():
            if isinstance(known, dict):
                hosts[address] = dict(known)
    for address, entry in current.items():
        known = hosts.get(address)
        if not isinstance(known, dict):
            known = {
                "ip": address,
                "mac": entry.mac,
                "interface": entry.interface,
                "hostname": entry.hostname,
                "state": entry.state,
                "first_seen": timestamp,
                "last_seen": timestamp,
                "present": True,
                "macs": {},
            }
            hosts[address] = known
        known["mac"] = entry.mac
        known["interface"] = entry.interface
        known["hostname"] = entry.hostname
        known["state"] = entry.state
        known["last_seen"] = timestamp
        known["present"] = True
        known["first_seen"] = known.get("first_seen") or timestamp
        macs = known.get("macs")
        if not isinstance(macs, dict):
            macs = {}
            known["macs"] = macs
        record = macs.get(entry.mac)
        if not isinstance(record, dict):
            macs[entry.mac] = {"first_seen": timestamp, "last_seen": timestamp}
        else:
            record["first_seen"] = record.get("first_seen") or timestamp
            record["last_seen"] = timestamp
    for address, known in hosts.items():
        if address not in current:
            known["present"] = False
    return {"version": STATE_VERSION, "updated_at": timestamp, "hosts": hosts}


# ----------------------------------------------------------------------
# public entry point
# ----------------------------------------------------------------------
def analyze_neighbors(
    state_file: str | None = None,
    persist: bool = True,
) -> tuple[NeighborsReport, ToolResult]:
    """Read the neighbour table and detect changes against a persisted state.

    Parameters
    ----------
    state_file:
        Path of the JSON file that holds the baseline of the known devices.
        Without it the module reports the current table only.
    persist:
        Maintain the state file. The file is read for the comparison and
        rewritten after every run, even when nothing changed, so that the
        history of the devices survives. With ``persist=False`` the file is
        neither read nor written.

    Returns
    -------
    tuple[NeighborsReport, ToolResult]:
        The structured report and the common result envelope.
    """
    system = platform.system()
    report = NeighborsReport(state_file=state_file)
    result = ToolResult(tool="arp", target="neighbour table")

    raw_entries, warnings = _collect_neighbors(system)
    for warning in warnings:
        LOGGER.warning("%s", warning)
    usable = _usable_entries(raw_entries)

    hostnames = _resolve_hostnames([entry["ip"] for entry in usable])
    timestamp = utc_now().isoformat()

    current: dict[str, NeighborEntry] = {}
    for entry in usable:
        address = entry["ip"]
        current[address] = NeighborEntry(
            ip=address,
            mac=entry.get("mac", ""),
            interface=entry.get("interface", ""),
            state=entry.get("state", ""),
            hostname=hostnames.get(address, ""),
            first_seen=timestamp,
            last_seen=timestamp,
        )

    state_status = "disabled"
    state_error: str | None = None
    previous: dict[str, Any] = {}
    if persist and state_file:
        path = Path(state_file)
        previous, state_status, state_error = _load_state(path)
        if state_status == "corrupted":
            LOGGER.error("%s", state_error)
        if state_status == "missing":
            state_status = "first_run"
        if state_status == "ok":
            new_hosts, changed_macs, disappeared = _compare(previous, current)
            report.new_hosts = new_hosts
            report.changed_macs = changed_macs
            report.disappeared = disappeared
            state_status = "compared"
        else:
            state_status = "rebuilt" if state_status == "corrupted" else "first_run"
        updated = _update_state(previous, current, timestamp)
        write_error = _write_state(path, updated)
        if write_error:
            state_error = write_error
            LOGGER.error("%s", write_error)
        hosts = updated.get("hosts")
        if isinstance(hosts, dict):
            for address, neighbor in current.items():
                known = hosts.get(address)
                if isinstance(known, dict):
                    neighbor.first_seen = str(known.get("first_seen") or timestamp)
                    neighbor.last_seen = str(known.get("last_seen") or timestamp)
    elif persist and not state_file:
        LOGGER.info("No state file was configured, the neighbour table is not compared.")

    report.entries = [current[address] for address in sorted(current)]
    if state_error:
        report.error = state_error

    _add_table_check(result, report, raw_entries, usable, warnings)
    _add_state_check(result, state_status, state_file, state_error)
    _add_new_devices_check(result, report.new_hosts, state_status)
    _add_mac_change_check(result, report.changed_macs)
    _add_disappeared_check(result, report.disappeared)

    result.summary = {
        "host_count": len(report.entries),
        "new_count": len(report.new_hosts),
        "changed_count": len(report.changed_macs),
        "gone_count": len(report.disappeared),
        "state_status": state_status,
        "state_file": state_file,
    }
    result.data = report.to_dict()
    if state_error:
        result.error = state_error
    return report, result


def _add_table_check(
    result: ToolResult,
    report: NeighborsReport,
    raw_entries: list[dict[str, str]],
    usable: list[dict[str, str]],
    warnings: list[str],
) -> None:
    """Add the check for the neighbour table itself."""
    ipv4 = sum(1 for entry in usable if _is_ipv4(entry["ip"]))
    ipv6 = len(usable) - ipv4
    if usable:
        message = f"{len(usable)} resolved neighbour(s) are known ({ipv4} IPv4, {ipv6} IPv6)."
        status = Status.OK
        severity = Severity.INFO
    elif raw_entries:
        message = (
            f"The neighbour table contains {len(raw_entries)} row(s), but none of them "
            "resolves to a hardware address."
        )
        status = Status.WARNING
        severity = Severity.INFO
    else:
        message = "The neighbour table could not be read."
        status = Status.ERROR
        severity = Severity.ERROR
    if warnings:
        message += " " + " ".join(warnings)
    result.add(
        CheckResult(
            name="Neighbour table",
            status=status,
            severity=severity,
            message=message,
            details={
                "rows": len(raw_entries),
                "resolved": len(usable),
                "ipv4": ipv4,
                "ipv6": ipv6,
                "warnings": warnings,
            },
            recommendation=(None if usable else "Check whether the platform tools are available."),
        )
    )


def _add_state_check(
    result: ToolResult,
    state_status: str,
    state_file: str | None,
    state_error: str | None,
) -> None:
    """Add the check that describes the baseline of the comparison."""
    if state_status == "disabled":
        message = "No state file was configured, the table was not compared with a baseline."
        status = Status.OK
        severity = Severity.INFO
    elif state_status == "first_run":
        message = (
            "First run / state rebuilt: no baseline was available, so no device "
            "comparison was made."
        )
        status = Status.OK
        severity = Severity.INFO
    elif state_status == "rebuilt":
        message = (
            "First run / state rebuilt: the state file was unusable and the baseline was rebuilt."
        )
        status = Status.ERROR
        severity = Severity.ERROR
    else:
        message = f"The state file '{state_file}' was compared with the current table."
        status = Status.OK
        severity = Severity.INFO
    if state_error:
        message += f" {state_error}"
    result.add(
        CheckResult(
            name="State file",
            status=status,
            severity=severity,
            message=message,
            confidence=Confidence.CONFIRMED,
            details={"state_status": state_status, "state_file": state_file},
            recommendation=(
                "Inspect or remove the state file and run the module again."
                if state_status == "rebuilt"
                else None
            ),
        )
    )


def _add_new_devices_check(
    result: ToolResult,
    new_hosts: list[dict[str, Any]],
    state_status: str,
) -> None:
    """Add the check for devices that appeared since the last run."""
    if state_status != "compared":
        message = (
            "No comparison was possible (first run / state rebuilt), therefore no new "
            "device can be reported."
        )
        status = Status.OK
        severity = Severity.INFO
    elif new_hosts:
        addresses = ", ".join(str(host.get("ip")) for host in new_hosts)
        message = f"{len(new_hosts)} new device(s) appeared since the last run: {addresses}."
        status = Status.WARNING
        severity = Severity.WARNING
    else:
        message = "No new device appeared since the last run."
        status = Status.OK
        severity = Severity.INFO
    result.add(
        CheckResult(
            name="New devices",
            status=status,
            severity=severity,
            message=message,
            details={"hosts": new_hosts},
            recommendation=(
                "Verify that the new device is authorised in the segment." if new_hosts else None
            ),
        )
    )


def _add_mac_change_check(result: ToolResult, changed_macs: list[dict[str, Any]]) -> None:
    """Add the check for hosts whose hardware address changed."""
    if changed_macs:
        details = ", ".join(
            f"{host.get('ip')}: {host.get('old_mac')} -> {host.get('new_mac')}"
            for host in changed_macs
        )
        message = (
            f"{len(changed_macs)} host(s) changed their hardware address: {details}. "
            "This can be a DHCP change or a spoofed address."
        )
        status = Status.WARNING
        severity = Severity.WARNING
    else:
        message = "No host changed its hardware address."
        status = Status.OK
        severity = Severity.INFO
    result.add(
        CheckResult(
            name="MAC change",
            status=status,
            severity=severity,
            message=message,
            confidence=Confidence.LIKELY if changed_macs else Confidence.CONFIRMED,
            details={"hosts": changed_macs},
            recommendation=(
                "Compare the change with the DHCP lease table of the segment."
                if changed_macs
                else None
            ),
        )
    )


def _add_disappeared_check(result: ToolResult, disappeared: list[dict[str, Any]]) -> None:
    """Add the check for hosts that are no longer present."""
    if disappeared:
        addresses = ", ".join(str(host.get("ip")) for host in disappeared)
        message = f"{len(disappeared)} host(s) are no longer present: {addresses}."
    else:
        message = "No known host disappeared since the last run."
    result.add(
        CheckResult(
            name="Devices disappeared",
            status=Status.OK,
            severity=Severity.INFO,
            message=message,
            details={"hosts": disappeared},
        )
    )

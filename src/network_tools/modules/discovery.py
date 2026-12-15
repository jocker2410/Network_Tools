#   File:       discovery.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Network discovery and inventory.

The module drives ``nmap`` to find the hosts of an explicitly named network
area and turns the result into an inventory that can be compared with a
previously stored one.

The legacy script ``Network_Monitor/nmap/ex01.py`` only updated its host list
when new hosts appeared. A host that disappeared and came back was therefore
never detected again, and a host that vanished was never reported. This module
always persists the current state and reports new *and* disappeared hosts.

Rules
-----
* There is no default scan range, the caller has to name the targets.
* ``nmap`` is executed with an argument list and never with a shell command
  string. The only flags used are the ones defined in
  :data:`PROFILE_ARGUMENTS`, the user can never inject an arbitrary flag.
* A failing scan is reported as an error, it never aborts the tool.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from network_tools.core.exceptions import ValidationError
from network_tools.core.logging import get_logger
from network_tools.core.models import CheckResult, Confidence, Severity, Status, ToolResult
from network_tools.core.utils import format_duration, utc_now
from network_tools.core.validation import is_private_address, validate_host, validate_timeout

__all__ = [
    "DEFAULT_SCAN_TIMEOUT",
    "PROFILE_ARGUMENTS",
    "STATE_VERSION",
    "HostRecord",
    "InventoryReport",
    "analyze_discovery",
    "build_result",
    "find_nmap",
]

LOGGER = get_logger(__name__)

STATE_VERSION = 1
DEFAULT_SCAN_TIMEOUT = 300.0
DEFAULT_STATE_FILE = "discovery_state.json"

PROFILE_ARGUMENTS: dict[str, list[str]] = {
    "fast": ["-sn", "-T4"],
    "normal": ["-sT", "--top-ports", "100", "-T4"],
    "detailed": ["-sT", "--top-ports", "1000", "-T4"],
    "services": ["-sT", "--top-ports", "1000", "-sV", "-T4"],
}

_SAFE_TARGET_RE = re.compile(r"^[A-Za-z0-9._:/\-]+$")


@dataclass(slots=True)
class HostRecord:
    """A single host of the inventory."""

    ip: str = ""
    mac: str | None = None
    vendor: str | None = None
    hostname: str | None = None
    status: str = ""
    services: list[dict[str, Any]] = field(default_factory=list)
    first_seen: str | None = None
    last_seen: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON serialisable representation."""
        return asdict(self)


@dataclass(slots=True)
class InventoryReport:
    """Structured result of one discovery run."""

    targets: list[str] = field(default_factory=list)
    hosts: list[HostRecord] = field(default_factory=list)
    new_hosts: list[str] = field(default_factory=list)
    disappeared_hosts: list[str] = field(default_factory=list)
    changed_hosts: list[dict[str, Any]] = field(default_factory=list)
    state_file: str | None = None
    duration_s: float = 0.0
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON serialisable representation."""
        return {
            "targets": list(self.targets),
            "hosts": [host.to_dict() for host in self.hosts],
            "new_hosts": list(self.new_hosts),
            "disappeared_hosts": list(self.disappeared_hosts),
            "changed_hosts": [dict(change) for change in self.changed_hosts],
            "state_file": self.state_file,
            "duration_s": round(self.duration_s, 3),
            "errors": list(self.errors),
        }


# ----------------------------------------------------------------------
# target validation
# ----------------------------------------------------------------------
def _validate_target(raw: str) -> str:
    """Validate a single nmap target and return it in normalised form.

    Only characters that are harmless inside an nmap argument are accepted, so
    a target can never turn into an option or into a second command.
    """
    candidate = raw.strip()
    if not candidate:
        raise ValidationError("A scan target must not be empty.")
    if not _SAFE_TARGET_RE.match(candidate):
        raise ValidationError(f"'{raw}' contains characters that are not allowed in a scan target.")
    if candidate.startswith("-"):
        raise ValidationError(f"'{raw}' is not a valid scan target.")
    if "/" in candidate:
        try:
            return str(ipaddress.ip_network(candidate, strict=False))
        except ValueError as exc:
            raise ValidationError(f"'{raw}' is not a valid CIDR network.") from exc
    if "-" in candidate:
        first, _, last = candidate.partition("-")
        try:
            start = ipaddress.ip_address(first)
            end = ipaddress.ip_address(last)
        except ValueError:
            return validate_host(candidate)
        if start.version != end.version:
            raise ValidationError(f"'{raw}' mixes IPv4 and IPv6 addresses.")
        return candidate
    return validate_host(candidate)


def _validate_targets(targets: list[str]) -> list[str]:
    """Validate every scan target."""
    validated: list[str] = []
    for target in targets:
        if not isinstance(target, str):
            raise ValidationError("Every scan target must be a string.")
        validated.append(_validate_target(target))
    return validated


def _scope_networks(targets: list[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Return the IP networks covered by the given targets."""
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for target in targets:
        try:
            networks.append(ipaddress.ip_network(target, strict=False))
        except ValueError:
            continue
    return networks


def _host_in_scope(
    ip: str,
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    """Return ``True`` when ``ip`` belongs to one of the scanned networks."""
    if not networks:
        return True
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return any(address.version == network.version and address in network for network in networks)


def _scope_label(targets: list[str]) -> str:
    """Describe the address space of the targets."""
    labels: list[str] = []
    for target in targets:
        try:
            network = ipaddress.ip_network(target, strict=False)
        except ValueError:
            labels.append("private" if is_private_address(target) else "unknown")
        else:
            labels.append("private" if network.is_private else "public")
    unique = set(labels)
    if unique == {"private"}:
        return "private"
    if "public" in unique and "private" in unique:
        return "mixed"
    if "public" in unique:
        return "public"
    if "private" in unique:
        return "private"
    return "unknown"


# ----------------------------------------------------------------------
# nmap execution
# ----------------------------------------------------------------------
def _candidate_nmap_paths() -> list[Path]:
    """Return the well known installation paths of the nmap executable."""
    candidates: list[Path] = []
    for variable in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
        base = os.environ.get(variable)
        if not base:
            continue
        root = Path(base)
        candidates.append(root / "Nmap" / "nmap.exe")
        candidates.append(root / "Programs" / "Nmap" / "nmap.exe")
    return candidates


def find_nmap() -> str | None:
    """Return the path of the nmap executable or ``None`` when it is missing."""
    for name in ("nmap", "nmap.exe"):
        found = shutil.which(name)
        if found:
            return found
    for candidate in _candidate_nmap_paths():
        if candidate.is_file():
            return str(candidate)
    return None


def _run_nmap(
    executable: str,
    arguments: list[str],
    targets: list[str],
    timeout: float,
) -> tuple[str, str, int]:
    """Run nmap with an argument list and return stdout, stderr and exit code."""
    command = [executable, *arguments, "-oX", "-", *targets]
    LOGGER.debug(
        "Starting nmap with %d fixed argument(s) for %d target(s).", len(arguments), len(targets)
    )
    completed = subprocess.run(
        command,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
        shell=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    return completed.stdout, completed.stderr, completed.returncode


def _last_lines(text: str, count: int = 5) -> str:
    """Return the last ``count`` non empty lines of ``text``."""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return " | ".join(lines[-count:]) if lines else "no diagnostic output"


def _parse_nmap_xml(xml_text: str) -> tuple[list[HostRecord], dict[str, int]]:
    """Parse the nmap XML output into host records and scan statistics."""
    root = ET.fromstring(xml_text)
    records: list[HostRecord] = []
    statistics = {"up": 0, "down": 0, "total": 0}
    for host_element in root.findall("host"):
        status_element = host_element.find("status")
        state = status_element.get("state", "") if status_element is not None else ""
        ip = ""
        mac: str | None = None
        vendor: str | None = None
        for address_element in host_element.findall("address"):
            address_type = address_element.get("addrtype", "")
            if address_type in ("ipv4", "ipv6"):
                ip = address_element.get("addr", "") or ip
            elif address_type == "mac":
                mac = address_element.get("addr")
                vendor = address_element.get("vendor")
        hostname: str | None = None
        hostnames_element = host_element.find("hostnames")
        if hostnames_element is not None:
            for hostname_element in hostnames_element.findall("hostname"):
                name = hostname_element.get("name")
                if name:
                    hostname = name
                    break
        services: list[dict[str, Any]] = []
        ports_element = host_element.find("ports")
        if ports_element is not None:
            for port_element in ports_element.findall("port"):
                state_element = port_element.find("state")
                if state_element is None or state_element.get("state") != "open":
                    continue
                service_element = port_element.find("service")
                name = service_element.get("name") if service_element is not None else None
                version = service_element.get("version") if service_element is not None else None
                product = service_element.get("product") if service_element is not None else None
                services.append(
                    {
                        "port": int(port_element.get("portid", "0") or 0),
                        "protocol": port_element.get("protocol", "tcp"),
                        "name": name,
                        "version": version,
                        "product": product,
                    }
                )
        if state == "up":
            records.append(
                HostRecord(
                    ip=ip,
                    mac=mac,
                    vendor=vendor,
                    hostname=hostname,
                    status=state,
                    services=services,
                )
            )
            statistics["up"] += 1
        elif state == "down":
            statistics["down"] += 1
    runstats_element = root.find("runstats")
    if runstats_element is not None:
        hosts_element = runstats_element.find("hosts")
        if hosts_element is not None:
            statistics["up"] = int(hosts_element.get("up", statistics["up"]) or 0)
            statistics["down"] = int(hosts_element.get("down", statistics["down"]) or 0)
            statistics["total"] = int(hosts_element.get("total", statistics["total"]) or 0)
    else:
        statistics["total"] = statistics["up"] + statistics["down"]
    records.sort(key=lambda host: host.ip)
    return records, statistics


# ----------------------------------------------------------------------
# inventory state
# ----------------------------------------------------------------------
def _load_state(path: Path) -> tuple[dict[str, dict[str, Any]], bool, str]:
    """Load the persisted inventory.

    Returns the known hosts, a flag that marks an unusable state file and a
    human readable message. A missing file is not an error, it is simply the
    first run of the inventory.
    """
    if not path.is_file():
        return {}, False, ""
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return {}, True, f"The inventory file '{path}' could not be read: {exc}"
    if not isinstance(document, dict) or not isinstance(document.get("hosts"), dict):
        return {}, True, f"The inventory file '{path}' does not contain a valid inventory."
    hosts: dict[str, dict[str, Any]] = {}
    for ip, entry in document["hosts"].items():
        if isinstance(entry, dict):
            hosts[str(ip)] = entry
    return hosts, False, ""


def _save_state(path: Path, hosts: dict[str, dict[str, Any]]) -> None:
    """Write the inventory atomically so that a crash cannot corrupt it."""
    document = {
        "version": STATE_VERSION,
        "updated_at": utc_now().isoformat(),
        "hosts": hosts,
    }
    parent = path.parent
    if str(parent):
        parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f"{path.name}.tmp")
    temporary.write_text(json.dumps(document, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(temporary, path)


def _service_signature(services: list[dict[str, Any]]) -> dict[str, tuple[str | None, str | None]]:
    """Return a comparable signature of a service list."""
    signature: dict[str, tuple[str | None, str | None]] = {}
    for service in services:
        key = f"{service.get('protocol', 'tcp')}/{service.get('port', '0')}"
        signature[key] = (service.get("name"), service.get("version"))
    return signature


def _compare_inventory(
    previous: dict[str, dict[str, Any]],
    current: dict[str, dict[str, Any]],
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> tuple[list[str], list[str], list[dict[str, Any]]]:
    """Compare two inventories and return new, disappeared and changed hosts."""
    scoped = {ip: entry for ip, entry in previous.items() if _host_in_scope(ip, networks)}
    new_hosts = sorted(ip for ip in current if ip not in scoped)
    disappeared = sorted(ip for ip in scoped if ip not in current)
    changed: list[dict[str, Any]] = []
    for ip in sorted(set(scoped) & set(current)):
        old_entry = scoped[ip]
        new_entry = current[ip]
        changes: dict[str, Any] = {}
        for name in ("mac", "hostname", "vendor"):
            old_value = old_entry.get(name)
            new_value = new_entry.get(name)
            if old_value != new_value:
                changes[name] = {"old": old_value, "new": new_value}
        old_services = list(old_entry.get("services") or [])
        new_services = list(new_entry.get("services") or [])
        if _service_signature(old_services) != _service_signature(new_services):
            changes["services"] = {"old": old_services, "new": new_services}
        if changes:
            changed.append(
                {
                    "ip": ip,
                    "changes": changes,
                    "first_seen": new_entry.get("first_seen"),
                    "last_seen": new_entry.get("last_seen"),
                }
            )
    return new_hosts, disappeared, changed


# ----------------------------------------------------------------------
# result building
# ----------------------------------------------------------------------
def build_result(
    report: InventoryReport,
    scan_ok: bool = True,
    profile: str = "fast",
    statistics: dict[str, int] | None = None,
) -> ToolResult:
    """Convert an :class:`InventoryReport` into the common result envelope."""
    result = ToolResult(tool="discovery", target=", ".join(report.targets))
    result.data = report.to_dict()

    if scan_ok:
        result.add(
            CheckResult(
                name="Scan",
                status=Status.OK,
                severity=Severity.OK,
                message=(
                    f"Nmap scanned {len(report.targets)} target(s) in "
                    f"{format_duration(report.duration_s)}."
                ),
                confidence=Confidence.CONFIRMED,
                details={
                    "profile": profile,
                    "targets": list(report.targets),
                    "scope": _scope_label(report.targets),
                    "statistics": dict(statistics or {}),
                },
            )
        )
    else:
        result.add(
            CheckResult(
                name="Scan",
                status=Status.ERROR,
                severity=Severity.ERROR,
                message=report.errors[0] if report.errors else "The scan failed.",
                confidence=Confidence.CONFIRMED,
                details={"errors": list(report.errors)},
                recommendation=(
                    "Install Nmap, make sure 'nmap' is on the PATH and check that the "
                    "targets are reachable from this host."
                ),
            )
        )

    result.add(
        CheckResult(
            name="Hosts discovered",
            status=Status.OK if report.hosts else Status.WARNING,
            severity=Severity.INFO if report.hosts else Severity.WARNING,
            message=f"{len(report.hosts)} host(s) answered the scan.",
            confidence=Confidence.CONFIRMED,
            details={
                "host_count": len(report.hosts),
                "hosts": [host.ip for host in report.hosts],
            },
        )
    )

    result.add(
        CheckResult(
            name="New hosts",
            status=Status.OK,
            severity=Severity.INFO,
            message=(
                f"{len(report.new_hosts)} new host(s): {', '.join(report.new_hosts)}"
                if report.new_hosts
                else "No new hosts were found."
            ),
            confidence=Confidence.CONFIRMED,
            details={"new_hosts": list(report.new_hosts)},
        )
    )

    result.add(
        CheckResult(
            name="Disappeared hosts",
            status=Status.OK,
            severity=Severity.INFO,
            message=(
                f"{len(report.disappeared_hosts)} host(s) disappeared: "
                f"{', '.join(report.disappeared_hosts)}"
                if report.disappeared_hosts
                else "No known host disappeared."
            ),
            confidence=Confidence.CONFIRMED,
            details={"disappeared_hosts": list(report.disappeared_hosts)},
        )
    )

    result.add(
        CheckResult(
            name="Changed hosts",
            status=Status.OK,
            severity=Severity.INFO,
            message=(
                f"{len(report.changed_hosts)} known host(s) changed."
                if report.changed_hosts
                else "No known host changed."
            ),
            confidence=Confidence.CONFIRMED,
            details={"changed_hosts": [dict(change) for change in report.changed_hosts]},
        )
    )

    if report.state_file:
        state_errors = [error for error in report.errors if "inventory" in error.lower()]
        if state_errors:
            result.add(
                CheckResult(
                    name="Inventory state",
                    status=Status.WARNING,
                    severity=Severity.WARNING,
                    message=(f"The inventory state was rebuilt: {state_errors[0]}"),
                    confidence=Confidence.CONFIRMED,
                    details={"state_file": report.state_file},
                    recommendation=(
                        "Check the inventory file and its permissions, then run the "
                        "scan again to obtain a trustworthy baseline."
                    ),
                )
            )
        else:
            result.add(
                CheckResult(
                    name="Inventory state",
                    status=Status.OK,
                    severity=Severity.INFO,
                    message=f"Inventory state is stored in '{report.state_file}'.",
                    confidence=Confidence.CONFIRMED,
                    details={"state_file": report.state_file},
                )
            )

    result.summary = {
        "host_count": len(report.hosts),
        "new_count": len(report.new_hosts),
        "gone_count": len(report.disappeared_hosts),
        "changed_count": len(report.changed_hosts),
        "duration_s": round(report.duration_s, 3),
        "profile": profile,
        "state_file": report.state_file,
        "error_count": len(report.errors),
    }
    return result


# ----------------------------------------------------------------------
# public entry point
# ----------------------------------------------------------------------
def analyze_discovery(
    targets: list[str],
    profile: str = "fast",
    state_file: str | None = None,
    persist: bool = True,
    detect_services: bool = False,
    *,
    timeout: float = DEFAULT_SCAN_TIMEOUT,
) -> tuple[InventoryReport, ToolResult]:
    """Scan the given targets and compare the result with a stored inventory.

    Parameters
    ----------
    targets:
        Explicit scan targets: host names, IP addresses, CIDR networks or IP
        ranges. An empty list is rejected, the module never scans a default
        range.
    profile:
        ``fast`` (host discovery only), ``normal`` (top 100 TCP ports),
        ``detailed`` (top 1000 TCP ports) or ``services`` (detected services
        and versions).
    state_file:
        Optional path of the JSON inventory used for the comparison.
    persist:
        Whether the current state is written back to ``state_file``. The state
        is written on every successful run, even when nothing changed.
    detect_services:
        Adds service version detection to every profile.
    timeout:
        Maximum duration of the nmap run in seconds.

    Returns
    -------
    tuple[InventoryReport, ToolResult]
        The structured report and the common result envelope.
    """
    if not targets:
        raise ValidationError(
            "No scan target specified. Name the hosts, the network or the address "
            "range explicitly, for example: nettools discovery --target 192.0.2.0/24."
        )
    profile_key = str(profile).strip().lower()
    if profile_key not in PROFILE_ARGUMENTS:
        raise ValidationError(
            f"Unknown scan profile '{profile}'. "
            f"Valid profiles: {', '.join(sorted(PROFILE_ARGUMENTS))}."
        )
    scan_timeout = validate_timeout(timeout)
    validated_targets = _validate_targets(targets)

    report = InventoryReport(targets=validated_targets)
    statistics: dict[str, int] = {"up": 0, "down": 0, "total": 0}
    scan_ok = False
    started = time.perf_counter()

    executable = find_nmap()
    if executable is None:
        report.errors.append(
            "The nmap executable was not found. Install Nmap and make sure 'nmap' "
            "is reachable through the PATH."
        )
    else:
        arguments = list(PROFILE_ARGUMENTS[profile_key])
        if detect_services and "-sV" not in arguments:
            arguments.append("-sV")
        try:
            stdout, stderr, returncode = _run_nmap(
                executable, arguments, validated_targets, scan_timeout
            )
        except subprocess.TimeoutExpired:
            report.errors.append(
                f"The nmap scan exceeded the timeout of {scan_timeout:g}s and was aborted."
            )
        except OSError as exc:
            report.errors.append(f"The nmap executable could not be started: {exc}")
        else:
            if returncode != 0:
                report.errors.append(f"nmap exited with code {returncode}: {_last_lines(stderr)}")
            elif not stdout.strip():
                report.errors.append(f"nmap did not return any XML output: {_last_lines(stderr)}")
            else:
                try:
                    hosts, statistics = _parse_nmap_xml(stdout)
                except ET.ParseError as exc:
                    report.errors.append(f"The nmap XML output could not be parsed: {exc}")
                else:
                    scan_ok = True
                    report.hosts = hosts

    state_path = Path(state_file) if state_file else None
    if state_path is not None:
        report.state_file = str(state_path)

    if scan_ok:
        timestamp = utc_now().isoformat()
        previous_hosts: dict[str, dict[str, Any]] = {}
        state_corrupted = False
        if state_path is not None:
            previous_hosts, state_corrupted, state_message = _load_state(state_path)
            if state_corrupted:
                report.errors.append(
                    f"{state_message} The inventory was rebuilt from the current scan."
                )
        for host in report.hosts:
            host.last_seen = timestamp
            host.first_seen = previous_hosts.get(host.ip, {}).get("first_seen") or timestamp
        current_hosts = {host.ip: host.to_dict() for host in report.hosts}
        if state_path is not None and not state_corrupted:
            new_hosts, disappeared, changed = _compare_inventory(
                previous_hosts, current_hosts, _scope_networks(validated_targets)
            )
            report.new_hosts = new_hosts
            report.disappeared_hosts = disappeared
            report.changed_hosts = changed
        if state_path is not None and persist:
            try:
                _save_state(state_path, current_hosts)
            except OSError as exc:
                report.errors.append(f"The inventory could not be written to '{state_path}': {exc}")

    report.duration_s = time.perf_counter() - started
    result = build_result(report, scan_ok=scan_ok, profile=profile_key, statistics=statistics)
    return report, result

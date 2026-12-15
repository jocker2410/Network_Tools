#   File:       validation.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Input validation and target authorisation.

Two principles are enforced here:

* Every measurement point has to be named explicitly. The toolkit never scans
  or probes a default network range on its own.
* Every value that reaches a socket or a command line is validated first, so a
  typo cannot turn into a surprising request.
"""

from __future__ import annotations

import csv
import ipaddress
import re
from collections.abc import Sequence
from pathlib import Path
from urllib.parse import urlparse

from network_tools.core.exceptions import AuthorizationError, ValidationError
from network_tools.core.models import TargetSpec

__all__ = [
    "ensure_authorised_targets",
    "is_hostname",
    "is_private_address",
    "normalize_host",
    "normalize_url",
    "parse_targets_csv",
    "validate_host",
    "validate_port",
    "validate_timeout",
    "validate_url",
]

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)
_LABEL_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")


def is_hostname(value: str) -> bool:
    """Return ``True`` if ``value`` looks like a syntactically valid hostname."""
    candidate = value.rstrip(".")
    if not candidate or len(candidate) > 253:
        return False
    labels = candidate.split(".")
    if not all(_LABEL_RE.match(label) for label in labels):
        return False
    # A top level label consisting only of digits is an IP address, not a name.
    return not labels[-1].isdigit()


def validate_host(host: str) -> str:
    """Validate a hostname or IP address and return it in normalised form."""
    if not host or not isinstance(host, str):
        raise ValidationError("A target host must be a non-empty string.")
    candidate = host.strip().strip("[]")
    if not candidate:
        raise ValidationError("A target host must be a non-empty string.")
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        pass
    if not _HOSTNAME_RE.match(candidate.rstrip(".")):
        raise ValidationError(f"'{host}' is not a valid hostname or IP address.")
    return candidate.rstrip(".")


def normalize_host(host: str) -> str:
    """Return a host in a canonical form without raising for unusual input."""
    try:
        return validate_host(host)
    except ValidationError:
        return host.strip().strip("[]")


def validate_port(port: int | str) -> int:
    """Validate a TCP/UDP port number."""
    try:
        value = int(port)
    except (TypeError, ValueError) as exc:
        raise ValidationError(f"'{port}' is not a valid port number.") from exc
    if not 1 <= value <= 65535:
        raise ValidationError(f"Port {value} is outside the valid range 1-65535.")
    return value


def validate_timeout(timeout: float) -> float:
    """Validate a timeout in seconds."""
    try:
        value = float(timeout)
    except (TypeError, ValueError) as exc:
        raise ValidationError(f"'{timeout}' is not a valid timeout.") from exc
    if value <= 0:
        raise ValidationError("A timeout must be greater than zero.")
    if value > 300:
        raise ValidationError("A timeout greater than 300 seconds is not accepted.")
    return value


def validate_url(url: str) -> str:
    """Validate a URL and add a default scheme when it is missing."""
    if not url or not isinstance(url, str):
        raise ValidationError("A URL must be a non-empty string.")
    candidate = url.strip()
    if "://" not in candidate:
        candidate = f"https://{candidate}"
    try:
        parsed = urlparse(candidate)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValidationError(f"'{url}' is not a valid URL: {exc}") from exc
    if parsed.scheme not in ("http", "https"):
        raise ValidationError(f"Unsupported URL scheme '{parsed.scheme}'. Use http or https.")
    if not hostname:
        raise ValidationError(f"'{url}' does not contain a hostname.")
    if port is not None and not 1 <= port <= 65535:
        raise ValidationError(f"'{url}' contains an invalid port number.")
    validate_host(hostname)
    return candidate


def normalize_url(url: str) -> str:
    """Return a URL with a scheme, raising :class:`ValidationError` when invalid."""
    return validate_url(url)


def is_private_address(host: str) -> bool:
    """Return ``True`` if ``host`` resolves to a private or loopback address."""
    candidate = normalize_host(host)
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return False
    return bool(address.is_private or address.is_loopback or address.is_link_local)


def ensure_authorised_targets(targets: Sequence[TargetSpec]) -> list[TargetSpec]:
    """Guarantee that at least one explicit target was supplied.

    The toolkit refuses to fall back to a default range or to a hard coded
    host. A measurement without an explicitly authorised target is never
    performed.
    """
    if not targets:
        raise AuthorizationError(
            "No target specified. Provide a host explicitly "
            "(for example: nettools tls firewall.example.com --port 443)."
        )
    return list(targets)


def parse_targets_csv(path: str | Path) -> list[TargetSpec]:
    """Read a CSV file describing multiple targets.

    Expected columns: ``host`` (required), ``port``, ``name``, ``protocol``,
    ``expected`` and ``sni``. Unknown columns are ignored, a missing header row
    is treated as a single column file containing host names.
    """
    csv_path = Path(path)
    if not csv_path.is_file():
        raise ValidationError(f"Target list '{csv_path}' does not exist.")
    targets: list[TargetSpec] = []
    with csv_path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.reader(handle)
        rows = [row for row in reader if row and any(cell.strip() for cell in row)]
    if not rows:
        raise ValidationError(f"Target list '{csv_path}' is empty.")

    header = [cell.strip().lower() for cell in rows[0]]
    if "host" in header or "hostname" in header or "ip" in header:
        index = {name: position for position, name in enumerate(header)}
        host_key = next(
            (key for key in ("host", "hostname", "ip") if key in index),
            "host",
        )
        host_index = index[host_key]
        data_rows = rows[1:]
    else:
        index = {"host": 0}
        host_key = "host"
        host_index = 0
        data_rows = rows

    for number, row in enumerate(data_rows, start=2):
        if host_index >= len(row):
            raise ValidationError(f"Line {number} in '{csv_path}' does not contain a host.")
        host = validate_host(row[host_index])
        port_raw = (
            row[index["port"]].strip() if "port" in index and index["port"] < len(row) else ""
        )
        port = validate_port(port_raw) if port_raw else None
        name = row[index["name"]].strip() if "name" in index and index["name"] < len(row) else ""
        protocol = (
            row[index["protocol"]].strip().lower()
            if "protocol" in index
            and index["protocol"] < len(row)
            and row[index["protocol"]].strip()
            else "tcp"
        )
        expected = (
            row[index["expected"]].strip().lower()
            if "expected" in index
            and index["expected"] < len(row)
            and row[index["expected"]].strip()
            else None
        )
        sni = row[index["sni"]].strip() if "sni" in index and index["sni"] < len(row) else ""
        targets.append(
            TargetSpec(
                host=host,
                port=port,
                name=name or None,
                protocol=protocol,
                expected=expected,
                sni=sni or None,
                source=str(csv_path),
            )
        )
    return targets

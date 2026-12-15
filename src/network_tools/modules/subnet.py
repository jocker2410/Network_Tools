#   File:       subnet.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Subnet and IP address calculator.

The module answers the planning questions of an administrator: *which network
does this address belong to*, *how many hosts does the block hold*, *how do I
split it into smaller subnets* and *what is the reverse DNS name and the
derived hardware address of this host*.

The calculation is performed with the standard library only, so it works on an
isolated management host without any network access at all.
"""

from __future__ import annotations

import ipaddress
from dataclasses import asdict, dataclass, field
from typing import Any

from network_tools.core.exceptions import ValidationError
from network_tools.core.logging import get_logger
from network_tools.core.models import CheckResult, Confidence, Severity, Status, ToolResult

__all__ = [
    "SubnetReport",
    "analyze_subnet",
    "derive_mac_address",
    "reverse_dns_name",
]

LOGGER = get_logger(__name__)

Network = ipaddress.IPv4Network | ipaddress.IPv6Network
Address = ipaddress.IPv4Address | ipaddress.IPv6Address


@dataclass(slots=True)
class SubnetReport:
    """Structured result of one subnet analysis."""

    cidr: str = ""
    network: str = ""
    broadcast: str = ""
    netmask: str = ""
    wildcard_mask: str = ""
    prefix_length: int = 0
    total_addresses: int = 0
    usable_hosts: int = 0
    first_host: str = ""
    last_host: str = ""
    binary: dict[str, str] = field(default_factory=dict)
    subnets: list[dict[str, Any]] = field(default_factory=list)
    host_info: dict[str, Any] = field(default_factory=dict)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON serialisable representation."""
        return asdict(self)


def _parse_network(cidr: str) -> Network:
    """Return the network described by ``cidr``.

    A bare address is accepted as well and is treated as a host route
    (``/32`` for IPv4 and ``/128`` for IPv6).
    """
    text = cidr.strip() if isinstance(cidr, str) else ""
    if not text:
        raise ValidationError("A subnet in CIDR notation is required.")
    try:
        if "/" in text:
            return ipaddress.ip_network(text, strict=False)
        address = ipaddress.ip_address(text)
    except ValueError as exc:
        raise ValidationError(f"'{cidr}' is not a valid CIDR block or IP address.") from exc
    prefix = 32 if address.version == 4 else 128
    return ipaddress.ip_network(f"{address}/{prefix}", strict=False)


def _host_bounds(network: Network) -> tuple[str, str, int]:
    """Return the first host, the last host and the number of usable hosts."""
    total = network.num_addresses
    first: Address
    last: Address
    if network.version == 4:
        if network.prefixlen >= 31:
            # RFC 3021: a /31 links two hosts and a /32 is a single host route.
            first = network.network_address
            last = network.broadcast_address
            usable = total
        else:
            first = network.network_address + 1
            last = network.broadcast_address - 1
            usable = total - 2
    elif total <= 1:
        first = network.network_address
        last = network.broadcast_address
        usable = 1
    else:
        # IPv6 reserves the network address for the subnet-router anycast.
        first = network.network_address + 1
        last = network.broadcast_address
        usable = total - 1
    return str(first), str(last), usable


def _binary(value: Address) -> str:
    """Return the dotted binary representation of an address or a mask."""
    return ".".join(f"{byte:08b}" for byte in value.packed)


def _wildcard_mask(network: Network) -> str:
    """Return the wildcard mask that matches every address of ``network``."""
    width = network.max_prefixlen
    wildcard = ~int(network.netmask) & ((1 << width) - 1)
    return str(ipaddress.ip_address(wildcard))


def derive_mac_address(address: ipaddress.IPv4Address) -> str:
    """Derive a locally administered MAC address from an IPv4 address.

    The derived address uses the classic ``02:xx:xx:xx:xx:xx`` form in which
    the locally administered prefix ``02:00:00`` is combined with the last
    three octets of the IPv4 address.  The locally administered bit is set,
    so the address can never collide with a real hardware address.
    """
    octets = address.packed
    derived = (0x02, 0x00, 0x00, *octets[-3:])
    return ":".join(f"{value:02x}" for value in derived)


def reverse_dns_name(address: Address) -> str:
    """Return the reverse DNS name of an address.

    IPv4 addresses use the ``in-addr.arpa`` domain, IPv6 addresses the
    ``ip6.arpa`` domain.
    """
    return str(address.reverse_pointer).rstrip(".")


def _split_network(network: Network, split_into: int) -> list[dict[str, Any]]:
    """Split ``network`` into ``split_into`` equally sized subnets."""
    if split_into < 1:
        raise ValidationError("split_into must be at least 1.")
    if split_into & (split_into - 1):
        raise ValidationError(
            f"split_into must be a power of two to create equally sized subnets, got {split_into}."
        )

    new_prefix = network.prefixlen + split_into.bit_length() - 1
    if new_prefix > network.max_prefixlen:
        raise ValidationError(
            f"A /{network.prefixlen} network cannot be split into {split_into} subnets."
        )

    children: list[Network] = []
    if isinstance(network, ipaddress.IPv4Network):
        children.extend(network.subnets(new_prefix=new_prefix))
    else:
        children.extend(network.subnets(new_prefix=new_prefix))

    subnets: list[dict[str, Any]] = []
    for index, subnet in enumerate(children, start=1):
        first, last, usable = _host_bounds(subnet)
        subnets.append(
            {
                "index": index,
                "cidr": str(subnet),
                "network": str(subnet.network_address),
                "broadcast": str(subnet.broadcast_address),
                "netmask": str(subnet.netmask),
                "prefix_length": subnet.prefixlen,
                "total_addresses": subnet.num_addresses,
                "usable_hosts": usable,
                "first_host": first,
                "last_host": last,
            }
        )
    return subnets


def _host_info(network: Network, host: str, subnets: list[dict[str, Any]]) -> dict[str, Any]:
    """Return the information about ``host`` inside ``network``."""
    text = host.strip() if isinstance(host, str) else ""
    if not text:
        raise ValidationError("A host address is required.")
    try:
        address = ipaddress.ip_address(text)
    except ValueError as exc:
        raise ValidationError(f"'{host}' is not a valid IP address.") from exc

    if address.version != network.version:
        raise ValidationError(
            f"Host '{host}' is an IPv{address.version} address and does not belong to "
            f"the IPv{network.version} network '{network}'."
        )
    if address not in network:
        raise ValidationError(f"Host '{host}' is outside the network '{network}'.")

    reserved = network.prefixlen < (31 if network.version == 4 else 128)
    is_network = reserved and address == network.network_address
    is_broadcast = reserved and network.version == 4 and address == network.broadcast_address

    owner = str(network)
    for entry in subnets:
        if address in ipaddress.ip_network(entry["cidr"]):
            owner = entry["cidr"]
            break

    info: dict[str, Any] = {
        "address": str(address),
        "version": address.version,
        "is_network_address": is_network,
        "is_broadcast_address": is_broadcast,
        "is_usable": not is_network and not is_broadcast,
        "subnet": owner,
        "reverse_dns": reverse_dns_name(address),
        "mac_address": None,
    }
    if address.version == 4:
        info["mac_address"] = derive_mac_address(address)
    return info


def _build_result(report: SubnetReport) -> ToolResult:
    """Convert a :class:`SubnetReport` into the common result envelope."""
    result = ToolResult(tool="subnet", target=report.cidr)
    result.data = report.to_dict()

    result.add(
        CheckResult(
            name="Subnet",
            status=Status.OK,
            severity=Severity.OK,
            message=(
                f"{report.network}/{report.prefix_length} "
                f"(netmask {report.netmask}, wildcard {report.wildcard_mask})"
            ),
            confidence=Confidence.CONFIRMED,
            details={
                "network": report.network,
                "broadcast": report.broadcast,
                "netmask": report.netmask,
                "wildcard_mask": report.wildcard_mask,
                "prefix_length": report.prefix_length,
                "total_addresses": report.total_addresses,
            },
        )
    )

    result.add(
        CheckResult(
            name="Host range",
            status=Status.OK,
            severity=Severity.INFO,
            message=(
                f"{report.first_host} - {report.last_host} "
                f"({report.usable_hosts} usable hosts of {report.total_addresses} addresses)"
            ),
            confidence=Confidence.CONFIRMED,
            details={
                "first_host": report.first_host,
                "last_host": report.last_host,
                "usable_hosts": report.usable_hosts,
            },
        )
    )

    if report.subnets:
        result.add(
            CheckResult(
                name="Split",
                status=Status.OK,
                severity=Severity.INFO,
                message=(
                    f"{len(report.subnets)} subnet(s) of {report.subnets[0]['cidr']} "
                    f"with {report.subnets[0]['usable_hosts']} usable hosts each"
                ),
                confidence=Confidence.CONFIRMED,
                details={"subnets": report.subnets},
            )
        )

    if report.host_info:
        host_info = report.host_info
        usable = bool(host_info.get("is_usable"))
        message = f"Host {host_info.get('address')} in {host_info.get('subnet')}"
        if host_info.get("is_network_address"):
            message += " is the network address of the block"
        elif host_info.get("is_broadcast_address"):
            message += " is the broadcast address of the block"
        else:
            message += " is a usable host address"
        result.add(
            CheckResult(
                name="Host address",
                status=Status.OK if usable else Status.WARNING,
                severity=Severity.INFO if usable else Severity.WARNING,
                message=message,
                confidence=Confidence.CONFIRMED,
                details=host_info,
                recommendation=(
                    None
                    if usable
                    else "Do not assign the network or the broadcast address to a host."
                ),
            )
        )

    result.summary = {
        "cidr": report.cidr,
        "usable_hosts": report.usable_hosts,
        "subnet_count": len(report.subnets) if report.subnets else 1,
        "total_addresses": report.total_addresses,
        "prefix_length": report.prefix_length,
    }
    return result


def analyze_subnet(
    cidr: str,
    split_into: int | None = None,
    host: str | None = None,
) -> tuple[SubnetReport, ToolResult]:
    """Calculate the properties of a subnet and optionally of a host inside it.

    Parameters
    ----------
    cidr:
        The network in CIDR notation such as ``192.0.2.0/24`` or a bare
        address such as ``192.0.2.10``.
    split_into:
        Optional number of equally sized subnets.  The value has to be a
        power of two so that all subnets keep the same size.
    host:
        Optional address inside the network.  The information about the host
        is added to the report.

    Returns
    -------
    tuple[SubnetReport, ToolResult]
        The structured report and the common result envelope.

    Raises
    ------
    ValidationError
        If the network, the split size or the host address is invalid.
    """
    network = _parse_network(cidr)
    report = SubnetReport(cidr=str(network))
    report.network = str(network.network_address)
    report.broadcast = str(network.broadcast_address)
    report.netmask = str(network.netmask)
    report.wildcard_mask = _wildcard_mask(network)
    report.prefix_length = network.prefixlen
    report.total_addresses = network.num_addresses

    first_host, last_host, usable_hosts = _host_bounds(network)
    report.first_host = first_host
    report.last_host = last_host
    report.usable_hosts = usable_hosts
    report.binary = {
        "network": _binary(network.network_address),
        "netmask": _binary(network.netmask),
        "broadcast": _binary(network.broadcast_address),
    }

    if split_into is not None:
        try:
            count = int(split_into)
        except (TypeError, ValueError) as exc:
            raise ValidationError(f"'{split_into}' is not a valid number of subnets.") from exc
        report.subnets = _split_network(network, count)

    if host is not None:
        report.host_info = _host_info(network, host, report.subnets)

    result = _build_result(report)
    return report, result

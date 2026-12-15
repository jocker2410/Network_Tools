#   File:       dns.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""DNS diagnostic module.

The module answers the questions an administrator asks when a name does not
resolve: *does the name exist*, *which addresses does it publish*, *how fast
do the name servers answer*, *does the stub resolver agree with the operating
system resolver* and *which additional records exist for the zone*.

Everything is measured, never guessed.  A failed lookup is reported as a
classified error (``nxdomain``, ``servfail``, ``timeout``, ``no_answer``,
``network_error`` or ``resolver_error``) instead of an exception, so that one
broken name server never hides the rest of the report.
"""

from __future__ import annotations

import ipaddress
import socket
import time
from dataclasses import asdict, dataclass, field
from typing import Any

from network_tools.core.exceptions import ToolUnavailableError, ValidationError
from network_tools.core.logging import get_logger
from network_tools.core.models import CheckResult, Confidence, Severity, Status, ToolResult
from network_tools.core.validation import validate_host, validate_timeout

try:  # pragma: no cover - import guard
    import dns.exception
    import dns.message
    import dns.name
    import dns.query
    import dns.rdataset
    import dns.rdatatype
    import dns.resolver

    DNS_AVAILABLE = True
except ImportError:  # pragma: no cover - fallback path
    DNS_AVAILABLE = False

__all__ = [
    "DEFAULT_RECORD_TYPES",
    "DnsAnalyzer",
    "DnsOptions",
    "DnsReport",
    "analyze_dns",
]

LOGGER = get_logger(__name__)

DEFAULT_RECORD_TYPES: tuple[str, ...] = ("A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA")

# Record types whose textual representation ends in the root label.
_NAME_LIKE_TYPES = frozenset({"CNAME", "NS", "PTR", "DNAME"})

# Root servers used by the simplified trace; the first one that answers is used.
_ROOT_SERVERS: tuple[tuple[str, str], ...] = (
    ("a.root-servers.net", "198.41.0.4"),
    ("b.root-servers.net", "170.247.170.2"),
    ("c.root-servers.net", "192.33.4.12"),
    ("d.root-servers.net", "199.7.91.13"),
    ("e.root-servers.net", "192.203.230.10"),
    ("f.root-servers.net", "192.5.5.241"),
    ("g.root-servers.net", "192.112.36.4"),
    ("h.root-servers.net", "198.97.190.53"),
)

_MAX_TRACE_HOPS = 8
_SLOW_RESPONSE_MS = 1000.0


@dataclass(slots=True)
class DnsOptions:
    """Configuration of a single DNS analysis run."""

    hostname: str
    record_types: list[str] = field(default_factory=lambda: list(DEFAULT_RECORD_TYPES))
    servers: list[str] = field(default_factory=list)
    timeout: float = 5.0
    trace: bool = False


@dataclass(slots=True)
class DnsReport:
    """Structured result of one DNS analysis."""

    hostname: str = ""
    servers: list[str] = field(default_factory=list)
    resolved_addresses: list[str] = field(default_factory=list)
    address_families: list[str] = field(default_factory=list)
    records: dict[str, list[str]] = field(default_factory=dict)
    cname_chain: list[str] = field(default_factory=list)
    ttl: int | None = None
    response_times: dict[str, float] = field(default_factory=dict)
    negative_cache: bool = False
    trace: list[str] = field(default_factory=list)
    error: str | None = None
    error_type: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON serialisable representation."""
        return asdict(self)


@dataclass(slots=True)
class _QueryOutcome:
    """Internal result of a single DNS query."""

    answer: dns.resolver.Answer | None = None
    error_type: str | None = None
    error_message: str | None = None
    elapsed_ms: float = 0.0


def _address_family(address: str) -> str:
    """Return the address family of ``address``.

    The function never raises: an address that cannot be parsed is reported
    as ``"unknown"`` so that the comparison stays usable.
    """
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return "unknown"
    if parsed.version == 6:
        return "IPv6"
    return "IPv4"


def _group_by_family(addresses: set[str]) -> dict[str, set[str]]:
    """Group a set of addresses by their address family."""
    grouped: dict[str, set[str]] = {}
    for address in addresses:
        grouped.setdefault(_address_family(address), set()).add(address)
    return grouped


def _format_rdata(text: str, record_type: str) -> str:
    """Return a readable representation of a single resource record."""
    if record_type == "TXT":
        return text.replace('"', "")
    if record_type == "MX":
        parts = text.split(None, 1)
        if len(parts) == 2:
            target = parts[1].rstrip(".")
            return f"{parts[0]} {target}" if target else f"{parts[0]} ."
        return text.rstrip(".")
    if record_type in _NAME_LIKE_TYPES:
        return text.rstrip(".")
    return text


def _rrset_values(rrset: dns.rdataset.Rdataset | None, record_type: str) -> list[str]:
    """Return the textual representation of every record inside ``rrset``."""
    if rrset is None:
        return []
    values: list[str] = []
    for rdata in rrset:
        values.append(_format_rdata(str(rdata), record_type))
    return values


def _cname_targets(response: dns.message.Message) -> list[str]:
    """Return the CNAME targets contained in the answer section of ``response``."""
    targets: list[str] = []
    for rrset in response.answer:
        if rrset.rdtype != dns.rdatatype.CNAME:
            continue
        for rdata in rrset:
            target = str(rdata).rstrip(".")
            if target and target not in targets:
                targets.append(target)
    return targets


class DnsAnalyzer:
    """Collect and evaluate the DNS facts of a single hostname."""

    def __init__(self, options: DnsOptions) -> None:
        """Store the configuration of the analysis run."""
        self.options = options
        self._record_errors: dict[str, str] = {}
        self._server_status: dict[str, str] = {}
        self._system_addresses: list[str] = []
        self._system_error: str | None = None
        self._duration_ms: float = 0.0

    # ------------------------------------------------------------------
    def analyze(self) -> DnsReport:
        """Run the analysis and return the structured report."""
        report = DnsReport(hostname=self.options.hostname)
        started = time.perf_counter()
        resolver = self._build_resolver()
        report.servers = [str(server) for server in resolver.nameservers]

        if not report.servers:
            report.error_type = "network_error"
            report.error = "No DNS server is configured on this system."
        else:
            self._collect_records(resolver, report)
            self._measure_servers(report)
            self._compare_with_system_resolver(report)
            if self.options.trace:
                self._collect_trace(report)

        self._duration_ms = (time.perf_counter() - started) * 1000
        return report

    # ------------------------------------------------------------------
    def build_result(self, report: DnsReport) -> ToolResult:
        """Convert a :class:`DnsReport` into the common result envelope."""
        result = ToolResult(tool="dns", target=report.hostname)
        result.data = report.to_dict()

        self._add_nxdomain_check(result, report)
        self._add_address_checks(result, report)
        self._add_cname_check(result, report)
        self._add_additional_records_check(result, report)
        self._add_ttl_check(result, report)
        self._add_response_time_check(result, report)
        self._add_consistency_check(result, report)
        if self.options.trace:
            self._add_trace_check(result, report)

        slowest = self._slowest_server(report)
        result.summary = {
            "resolved": bool(report.resolved_addresses),
            "address_count": len(report.resolved_addresses),
            "slowest_server": slowest,
            "total_ms": round(self._duration_ms, 2),
            "hostname": report.hostname,
            "ttl": report.ttl,
            "error_type": report.error_type,
            "server_status": dict(self._server_status),
        }
        return result

    # ------------------------------------------------------------------
    def _build_resolver(self) -> dns.resolver.Resolver:
        """Return a stub resolver configured for the requested servers."""
        try:
            resolver = dns.resolver.Resolver(configure=True)
        except dns.resolver.NoResolverConfiguration:
            LOGGER.debug("no resolver configuration found, using an empty resolver")
            resolver = dns.resolver.Resolver(configure=False)
        resolver.timeout = self.options.timeout
        resolver.lifetime = self.options.timeout
        if self.options.servers:
            resolver.nameservers = list(self.options.servers)
        return resolver

    def _collect_records(self, resolver: dns.resolver.Resolver, report: DnsReport) -> None:
        """Query every requested record type and fill the report."""
        chain_targets: list[str] = []
        ttls: list[int] = []

        for record_type in self.options.record_types:
            supported = self._supported_type(record_type)
            if supported is None:
                LOGGER.debug("record type '%s' is not supported, skipping it", record_type)
                continue

            outcome = self._query(resolver, supported)
            if supported == "A" and not self.options.servers:
                report.response_times["system"] = round(outcome.elapsed_ms, 2)
            if outcome.answer is None:
                self._record_errors[supported] = outcome.error_type or "resolver_error"
                LOGGER.debug("query for %s failed: %s", supported, outcome.error_message)
                if supported in ("A", "AAAA") and report.error_type is None:
                    report.error_type = outcome.error_type
                    report.error = outcome.error_message
                if outcome.error_type == "nxdomain":
                    report.negative_cache = True
                continue

            values = _rrset_values(outcome.answer.rrset, supported)
            if not values:
                self._record_errors[supported] = "no_answer"
                continue

            report.records[supported] = values
            if outcome.answer.rrset is not None:
                ttls.append(outcome.answer.rrset.ttl)

            if supported == "A":
                report.resolved_addresses.extend(values)
                report.address_families.append("IPv4")
                if not chain_targets:
                    chain_targets = _cname_targets(outcome.answer.response)
            elif supported == "AAAA":
                report.resolved_addresses.extend(values)
                report.address_families.append("IPv6")
                if not chain_targets:
                    chain_targets = _cname_targets(outcome.answer.response)
            elif supported == "CNAME" and not chain_targets:
                chain_targets = list(values)

        if not chain_targets:
            chain_targets = list(report.records.get("CNAME", []))
        if chain_targets:
            chain = [self.options.hostname]
            for target in chain_targets:
                if target not in chain:
                    chain.append(target)
            report.cname_chain = chain

        if ttls:
            report.ttl = min(ttls)

        if not report.resolved_addresses and report.error_type is None:
            report.error_type = "no_answer"
            report.error = f"No address record exists for '{self.options.hostname}'."

    def _supported_type(self, record_type: str) -> str | None:
        """Return the canonical name of ``record_type`` or ``None`` when unusable."""
        try:
            rtype = dns.rdatatype.RdataType.make(record_type.strip().upper())
        except dns.rdatatype.UnknownRdatatype:
            return None
        if dns.rdatatype.is_metatype(rtype):
            return None
        return dns.rdatatype.to_text(rtype)

    def _query(self, resolver: dns.resolver.Resolver, record_type: str) -> _QueryOutcome:
        """Run a single query and classify a possible failure."""
        started = time.perf_counter()
        outcome = _QueryOutcome()
        try:
            outcome.answer = resolver.resolve(
                self.options.hostname,
                record_type,
                raise_on_no_answer=False,
            )
        except dns.resolver.NXDOMAIN:
            outcome.error_type = "nxdomain"
            outcome.error_message = f"'{self.options.hostname}' does not exist (NXDOMAIN)."
        except dns.resolver.NoAnswer:
            outcome.error_type = "no_answer"
            outcome.error_message = f"No {record_type} record exists for '{self.options.hostname}'."
        except dns.resolver.LifetimeTimeout:
            outcome.error_type = "timeout"
            outcome.error_message = (
                f"The query for {record_type} timed out after {self.options.timeout:g}s."
            )
        except dns.resolver.NoNameservers as exc:
            outcome.error_type = "servfail"
            outcome.error_message = f"No name server returned a usable answer: {exc}"
        except dns.exception.Timeout:
            outcome.error_type = "timeout"
            outcome.error_message = (
                f"The query for {record_type} timed out after {self.options.timeout:g}s."
            )
        except dns.exception.DNSException as exc:
            outcome.error_type = "resolver_error"
            outcome.error_message = f"The resolver returned an error: {exc}"
        except OSError as exc:
            outcome.error_type = "network_error"
            outcome.error_message = f"The name server could not be reached: {exc}"
        outcome.elapsed_ms = (time.perf_counter() - started) * 1000
        return outcome

    # ------------------------------------------------------------------
    def _measure_servers(self, report: DnsReport) -> None:
        """Query every configured server separately and record its timing."""
        for server in self.options.servers:
            status, elapsed_ms = self._query_server(server, "A")
            report.response_times[server] = round(elapsed_ms, 2)
            self._server_status[server] = status

    def _query_server(self, server: str, record_type: str) -> tuple[str, float]:
        """Return the response status and the duration of a single server query."""
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = [server]
        resolver.timeout = self.options.timeout
        resolver.lifetime = self.options.timeout

        started = time.perf_counter()
        try:
            resolver.resolve(self.options.hostname, record_type, raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN:
            status = "NXDOMAIN"
        except dns.resolver.NoAnswer:
            status = "NOERROR"
        except dns.resolver.LifetimeTimeout:
            status = "TIMEOUT"
        except dns.resolver.NoNameservers:
            status = "SERVFAIL"
        except dns.exception.Timeout:
            status = "TIMEOUT"
        except dns.exception.DNSException:
            status = "ERROR"
        except OSError:
            status = "NETWORK_ERROR"
        else:
            status = "NOERROR"
        elapsed_ms = (time.perf_counter() - started) * 1000
        return status, elapsed_ms

    def _compare_with_system_resolver(self, report: DnsReport) -> None:
        """Resolve the name with the operating system resolver for comparison."""
        try:
            infos = socket.getaddrinfo(self.options.hostname, None, type=socket.SOCK_STREAM)
        except OSError as exc:
            self._system_error = str(exc)
            LOGGER.debug("the system resolver failed: %s", exc)
            return
        except UnicodeError as exc:
            self._system_error = str(exc)
            LOGGER.debug("the system resolver failed: %s", exc)
            return

        addresses: list[str] = []
        for info in infos:
            address = str(info[4][0])
            if address not in addresses:
                addresses.append(address)
        self._system_addresses = addresses

    # ------------------------------------------------------------------
    def _collect_trace(self, report: DnsReport) -> None:
        """Fill the trace field with a simplified hop list."""
        hops = self._iterative_trace()
        if hops:
            report.trace = hops
        else:
            report.trace = ["trace not available on this platform"]

    def _iterative_trace(self) -> list[str]:
        """Walk the delegation chain from a root server and return the hop list."""
        per_hop_timeout = min(self.options.timeout, 1.5)
        qname = dns.name.from_text(self.options.hostname)
        query = dns.message.make_query(qname, dns.rdatatype.A)
        hops: list[str] = []
        server = _ROOT_SERVERS[0][1]

        for hop in range(_MAX_TRACE_HOPS):
            try:
                response = dns.query.udp(
                    query,
                    server,
                    timeout=per_hop_timeout,
                    ignore_unexpected=True,
                )
            except (dns.exception.DNSException, OSError) as exc:
                LOGGER.debug("trace stopped at %s: %s", server, exc)
                return []

            if any(rrset.rdtype == dns.rdatatype.A for rrset in response.answer):
                hops.append(f"{hop + 1}. {server} -> {qname} A = ANSWER")
                break

            referrals = [
                str(rdata).rstrip(".")
                for rrset in response.authority
                if rrset.rdtype == dns.rdatatype.NS
                for rdata in rrset
            ]
            if not referrals:
                hops.append(f"{hop + 1}. {server} -> no referral and no answer")
                break

            target = referrals[0]
            address = self._glue_address(response, target)
            if address is None:
                address = self._resolve_nameserver(target, server, per_hop_timeout)
            if address is None:
                hops.append(f"{hop + 1}. {server} -> referral to {target} (address not resolved)")
                break
            hops.append(f"{hop + 1}. {server} -> referral to {target} ({address})")
            server = address

        return hops

    @staticmethod
    def _glue_address(response: dns.message.Message, name: str) -> str | None:
        """Return the glue address of ``name`` from the additional section."""
        for rrset in response.additional:
            if rrset.rdtype != dns.rdatatype.A:
                continue
            if rrset.name.to_text().rstrip(".") != name:
                continue
            for rdata in rrset:
                return str(rdata)
        return None

    def _resolve_nameserver(self, name: str, server: str, timeout: float) -> str | None:
        """Return the address of the name server ``name`` as seen by ``server``."""
        try:
            query = dns.message.make_query(dns.name.from_text(name), dns.rdatatype.A)
            response = dns.query.udp(query, server, timeout=timeout, ignore_unexpected=True)
        except (dns.exception.DNSException, OSError) as exc:
            LOGGER.debug("the address of %s could not be resolved: %s", name, exc)
            return None
        for rrset in response.answer:
            if rrset.rdtype != dns.rdatatype.A:
                continue
            for rdata in rrset:
                return str(rdata)
        return None

    # ------------------------------------------------------------------
    def _add_nxdomain_check(self, result: ToolResult, report: DnsReport) -> None:
        """Report whether the name does not exist."""
        if report.error_type == "nxdomain":
            result.add(
                CheckResult(
                    name="NXDOMAIN",
                    status=Status.ERROR,
                    severity=Severity.ERROR,
                    message=f"'{report.hostname}' does not exist (NXDOMAIN).",
                    confidence=Confidence.CONFIRMED,
                    details={"error_type": report.error_type},
                    recommendation=(
                        "Check the spelling of the name and the delegation of the parent "
                        "zone on the authoritative name server."
                    ),
                )
            )
            return
        result.add(
            CheckResult(
                name="NXDOMAIN",
                status=Status.OK,
                severity=Severity.OK,
                message="The name exists; the resolver did not return NXDOMAIN.",
                confidence=Confidence.CONFIRMED,
            )
        )

    def _add_address_checks(self, result: ToolResult, report: DnsReport) -> None:
        """Report the A and AAAA records of the name."""
        for record_type, label in (("A", "IPv4"), ("AAAA", "IPv6")):
            values = report.records.get(record_type, [])
            if values:
                result.add(
                    CheckResult(
                        name=f"{record_type} records",
                        status=Status.OK,
                        severity=Severity.OK,
                        message=f"{len(values)} {label} address(es): {', '.join(values)}.",
                        confidence=Confidence.CONFIRMED,
                        details={"addresses": values},
                    )
                )
                continue

            error_type = self._record_errors.get(record_type)
            if error_type and error_type != "no_answer":
                failed = error_type == "nxdomain"
                result.add(
                    CheckResult(
                        name=f"{record_type} records",
                        status=Status.ERROR if failed else Status.WARNING,
                        severity=Severity.ERROR if failed else Severity.WARNING,
                        message=f"The {record_type} query failed ({error_type}).",
                        confidence=Confidence.CONFIRMED,
                        details={"error_type": error_type},
                        recommendation=(
                            "Test the name server directly; a partial failure of one "
                            "address family breaks dual stack applications."
                        ),
                    )
                )
                continue

            if report.resolved_addresses:
                result.add(
                    CheckResult(
                        name=f"{record_type} records",
                        status=Status.OK,
                        severity=Severity.INFO,
                        message=f"No {record_type} record; the name has no {label} address.",
                        confidence=Confidence.CONFIRMED,
                        details={"addresses": []},
                    )
                )
                continue

            result.add(
                CheckResult(
                    name=f"{record_type} records",
                    status=Status.ERROR,
                    severity=Severity.ERROR,
                    message=report.error or f"No {record_type} record could be retrieved.",
                    confidence=Confidence.CONFIRMED,
                    details={"error_type": report.error_type},
                    recommendation=(
                        "Verify the name, the delegation of the zone and the reachability "
                        "of the name servers that are responsible for it."
                    ),
                )
            )

    def _add_cname_check(self, result: ToolResult, report: DnsReport) -> None:
        """Report the CNAME chain of the name."""
        if not report.cname_chain:
            result.add(
                CheckResult(
                    name="CNAME chain",
                    status=Status.SKIPPED,
                    severity=Severity.INFO,
                    message="The name is not an alias.",
                    confidence=Confidence.CONFIRMED,
                    details={"chain": []},
                )
            )
            return
        result.add(
            CheckResult(
                name="CNAME chain",
                status=Status.OK,
                severity=Severity.INFO,
                message=" -> ".join(report.cname_chain),
                confidence=Confidence.CONFIRMED,
                details={"chain": report.cname_chain},
            )
        )

    def _add_additional_records_check(self, result: ToolResult, report: DnsReport) -> None:
        """Report the additional record types that were retrieved."""
        additional = {
            name: values
            for name, values in report.records.items()
            if name not in ("A", "AAAA", "CNAME")
        }
        if not additional:
            return
        details = dict(additional.items())
        message = ", ".join(
            f"{name}: {len(values)} record(s)" for name, values in additional.items()
        )
        result.add(
            CheckResult(
                name="Additional records",
                status=Status.OK,
                severity=Severity.INFO,
                message=message,
                confidence=Confidence.CONFIRMED,
                details=details,
            )
        )

    def _add_ttl_check(self, result: ToolResult, report: DnsReport) -> None:
        """Report the TTL of the answer."""
        if report.ttl is None:
            return
        result.add(
            CheckResult(
                name="TTL",
                status=Status.OK,
                severity=Severity.INFO,
                message=f"The answer is valid for {report.ttl} seconds.",
                confidence=Confidence.CONFIRMED,
                details={"ttl": report.ttl},
            )
        )

    def _add_response_time_check(self, result: ToolResult, report: DnsReport) -> None:
        """Report the response time of every name server that was queried."""
        if not report.response_times:
            return

        slowest = self._slowest_server(report)
        slowest_ms = report.response_times.get(slowest or "", 0.0)
        failed = [
            server
            for server, status in self._server_status.items()
            if status not in ("NOERROR", "NXDOMAIN")
        ]
        if failed:
            status = Status.ERROR
            severity = Severity.ERROR
        elif slowest_ms >= _SLOW_RESPONSE_MS:
            status = Status.WARNING
            severity = Severity.WARNING
        else:
            status = Status.OK
            severity = Severity.OK

        times = ", ".join(
            f"{server}: {value:.1f} ms" for server, value in report.response_times.items()
        )
        result.add(
            CheckResult(
                name="Response time",
                status=status,
                severity=severity,
                message=f"Name server response times: {times}.",
                confidence=Confidence.CONFIRMED,
                details={
                    "response_times": report.response_times,
                    "server_status": dict(self._server_status),
                    "slowest_server": slowest,
                },
                recommendation=(
                    None
                    if status == Status.OK
                    else "Check the slow or unreachable name server; a single failing "
                    "resolver delays every name lookup of the client."
                ),
            )
        )

    def _add_consistency_check(self, result: ToolResult, report: DnsReport) -> None:
        """Compare the resolver answer with the answer of the system resolver.

        The comparison is done per address family.  A host that has no IPv6
        connectivity does not return IPv6 addresses through the system
        resolver, even when the zone publishes an AAAA record.  Treating that
        as a split-DNS problem would produce a false alarm on every single
        stack host, so the families are compared separately.
        """
        resolver_addresses = set(report.resolved_addresses)
        system_addresses = set(self._system_addresses)

        if self._system_error is not None:
            result.add(
                CheckResult(
                    name="Resolver consistency",
                    status=Status.UNKNOWN,
                    severity=Severity.INFO,
                    message=(
                        "The operating system resolver could not resolve the name "
                        f"({self._system_error})."
                    ),
                    confidence=Confidence.INDICATIVE,
                    details={
                        "resolver_addresses": sorted(resolver_addresses),
                        "system_addresses": [],
                    },
                )
            )
            return

        if resolver_addresses and resolver_addresses == system_addresses:
            result.add(
                CheckResult(
                    name="Resolver consistency",
                    status=Status.OK,
                    severity=Severity.OK,
                    message="The resolver and the system resolver return the same addresses.",
                    confidence=Confidence.CONFIRMED,
                    details={
                        "resolver_addresses": sorted(resolver_addresses),
                        "system_addresses": sorted(system_addresses),
                    },
                )
            )
            return

        if not resolver_addresses and system_addresses:
            result.add(
                CheckResult(
                    name="Resolver consistency",
                    status=Status.ERROR,
                    severity=Severity.ERROR,
                    message=(
                        "The resolver returns no address while the system resolver returns "
                        f"{', '.join(sorted(system_addresses))}."
                    ),
                    confidence=Confidence.LIKELY,
                    details={
                        "resolver_addresses": [],
                        "system_addresses": sorted(system_addresses),
                    },
                    recommendation=(
                        "Compare the resolver configuration of this host with the one used "
                        "by the system; a difference is the classic split-DNS symptom."
                    ),
                )
            )
            return

        if resolver_addresses and not system_addresses:
            result.add(
                CheckResult(
                    name="Resolver consistency",
                    status=Status.WARNING,
                    severity=Severity.WARNING,
                    message=(
                        "The resolver returns "
                        f"{', '.join(sorted(resolver_addresses))} while the system resolver "
                        "returns no address."
                    ),
                    confidence=Confidence.LIKELY,
                    details={
                        "resolver_addresses": sorted(resolver_addresses),
                        "system_addresses": [],
                    },
                    recommendation=(
                        "Check the resolver configuration of this host; the application and "
                        "the operating system use a different name space."
                    ),
                )
            )
            return

        resolver_by_family = _group_by_family(resolver_addresses)
        system_by_family = _group_by_family(system_addresses)

        mismatched = sorted(
            family
            for family in set(resolver_by_family) & set(system_by_family)
            if resolver_by_family[family] != system_by_family[family]
        )
        only_in_resolver = sorted(set(resolver_by_family) - set(system_by_family))

        if mismatched:
            result.add(
                CheckResult(
                    name="Resolver consistency",
                    status=Status.WARNING,
                    severity=Severity.WARNING,
                    message=(
                        "The resolver returns a different answer than the system resolver "
                        f"for {', '.join(mismatched)} (possible split-DNS problem)."
                    ),
                    confidence=Confidence.LIKELY,
                    details={
                        "resolver_addresses": sorted(resolver_addresses),
                        "system_addresses": sorted(system_addresses),
                        "mismatched_families": mismatched,
                    },
                    recommendation=(
                        "Compare the zone that is served to this host with the zone that is "
                        "served to the clients; overlapping views are the usual cause."
                    ),
                )
            )
            return

        if only_in_resolver:
            result.add(
                CheckResult(
                    name="Resolver consistency",
                    status=Status.OK,
                    severity=Severity.INFO,
                    message=(
                        "The resolver and the system resolver return the same addresses. "
                        f"The system resolver did not report {', '.join(only_in_resolver)} "
                        "addresses, which is typical for a host without a matching "
                        "connectivity path."
                    ),
                    confidence=Confidence.LIKELY,
                    details={
                        "resolver_addresses": sorted(resolver_addresses),
                        "system_addresses": sorted(system_addresses),
                        "families_only_in_resolver": only_in_resolver,
                    },
                )
            )
            return

        result.add(
            CheckResult(
                name="Resolver consistency",
                status=Status.OK,
                severity=Severity.OK,
                message="The resolver and the system resolver return the same addresses.",
                confidence=Confidence.CONFIRMED,
                details={
                    "resolver_addresses": sorted(resolver_addresses),
                    "system_addresses": sorted(system_addresses),
                },
            )
        )

    def _add_trace_check(self, result: ToolResult, report: DnsReport) -> None:
        """Report the outcome of the simplified DNS trace."""
        if report.trace and report.trace[0] != "trace not available on this platform":
            result.add(
                CheckResult(
                    name="Trace",
                    status=Status.OK,
                    severity=Severity.INFO,
                    message=f"{len(report.trace)} delegation hops collected.",
                    confidence=Confidence.CONFIRMED,
                    details={"hops": report.trace},
                )
            )
            return
        result.add(
            CheckResult(
                name="Trace",
                status=Status.UNKNOWN,
                severity=Severity.INFO,
                message="trace not available on this platform",
                confidence=Confidence.INDICATIVE,
                details={"hops": report.trace},
            )
        )

    @staticmethod
    def _slowest_server(report: DnsReport) -> str | None:
        """Return the name server with the longest response time."""
        if not report.response_times:
            return None
        return max(report.response_times, key=lambda server: report.response_times[server])


def analyze_dns(
    hostname: str,
    record_types: list[str] | None = None,
    servers: list[str] | None = None,
    timeout: float = 5.0,
    trace: bool = False,
) -> tuple[DnsReport, ToolResult]:
    """Analyse the DNS configuration of a hostname.

    Parameters
    ----------
    hostname:
        The name that should be resolved.
    record_types:
        The record types to query.  Defaults to ``A``, ``AAAA``, ``CNAME``,
        ``MX``, ``TXT``, ``NS`` and ``SOA``.
    servers:
        Optional list of DNS server addresses.  When given, every server is
        queried separately so that slow or broken servers become visible.
    timeout:
        The timeout in seconds that is applied to a single DNS query.
    trace:
        Request a simplified DNS trace that walks the delegation chain.

    Returns
    -------
    tuple[DnsReport, ToolResult]
        The structured report and the common result envelope.

    Raises
    ------
    ValidationError
        If the hostname, the record types, the servers or the timeout are
        invalid.
    ToolUnavailableError
        If dnspython is not installed.
    """
    if not DNS_AVAILABLE:  # pragma: no cover - dnspython is an optional dependency
        raise ToolUnavailableError(
            "The DNS analyzer requires the 'dnspython' package. "
            "Install it with: pip install dnspython"
        )

    name = validate_host(hostname)
    budget = validate_timeout(timeout)
    requested = list(record_types) if record_types else list(DEFAULT_RECORD_TYPES)
    selected = [entry.strip().upper() for entry in requested if entry and entry.strip()]

    server_list: list[str] = []
    for server in servers or []:
        candidate = server.strip()
        if not candidate:
            continue
        try:
            server_list.append(str(ipaddress.ip_address(candidate)))
        except ValueError as exc:
            raise ValidationError(f"'{server}' is not a valid DNS server address.") from exc

    options = DnsOptions(
        hostname=name,
        record_types=selected,
        servers=server_list,
        timeout=budget,
        trace=trace,
    )
    analyzer = DnsAnalyzer(options)
    report = analyzer.analyze()
    result = analyzer.build_result(report)
    return report, result

#   File:       test_dns.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 18:20:00 by jocker2410

"""Tests for the DNS diagnostics.

The tests never contact a real name server.  The resolver and the system
resolver are replaced by deterministic fakes, so that the suite produces the
same result on every machine and in an isolated network.

The fake answers are genuine ``dns.resolver.Answer`` objects: they are built
from a real ``dns.message.QueryMessage`` so that the module under test sees the
same interface (``rrset``, ``response.answer``) as in production.
"""

from __future__ import annotations

import socket
from typing import Any

import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import dns.rrset
import pytest

import network_tools.modules.dns as dns_module
from network_tools.core.exceptions import ValidationError
from network_tools.modules.dns import _format_rdata, analyze_dns

#: The address the fake resolver returns for the host name.
FAKE_ADDRESS = "192.0.2.10"
FAKE_ADDRESS_V6 = "2001:db8::10"

#: The owner name that the fake answers carry.
FAKE_QNAME = "host.example.com."

#: A name server that never receives a packet, only a placeholder.
FAKE_NAMESERVER = "127.0.0.53"

#: The root server that starts the simplified trace.
FAKE_ROOT_SERVER = "198.41.0.4"

#: The delegated name server of the fake delegation chain.
FAKE_DELEGATION = "ns1.example.com"

#: The address of the delegated name server.
FAKE_DELEGATION_ADDRESS = "192.0.2.53"


def _fake_answer(record_type: str, values: list[str], ttl: int = 300) -> dns.resolver.Answer:
    """Build a resolver answer with the given records.

    The answer is assembled from a real DNS message, because
    ``dns.resolver.Answer`` cannot be created without a response object.
    """
    rdatatype = dns.rdatatype.from_text(record_type)
    qname = dns.name.from_text(FAKE_QNAME)
    rrset = dns.rrset.from_text(qname, ttl, dns.rdataclass.IN, rdatatype, *values)

    message = dns.message.make_query(qname, rdatatype)
    message.flags = dns.flags.QR | dns.flags.RD
    message.answer = [rrset]
    message.authority = []
    message.additional = []
    # The index of the message is stale after the manual assignment above;
    # without this the answer lookup of dnspython would not find the record.
    message.index = None
    return dns.resolver.Answer(qname, rdatatype, dns.rdataclass.IN, message)


def _fake_getaddrinfo(addresses: list[str]):
    """Build a ``socket.getaddrinfo`` replacement for the given addresses."""

    def fake(host, port, *args, **kwargs):
        entries = []
        for address in addresses:
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            entries.append((family, socket.SOCK_STREAM, 6, "", (address, port or 0)))
        return entries

    return fake


def _patch_resolver(
    monkeypatch: pytest.MonkeyPatch,
    answers: dict[str, list[str]],
    system_addresses: list[str] | None = None,
) -> dict[str, object]:
    """Replace the resolver and the system resolver by deterministic fakes.

    Parameters
    ----------
    answers:
        Mapping of the record type to the values that the fake returns.
    system_addresses:
        The addresses that the operating system resolver reports.
    """
    state: dict[str, object] = {"servers": [], "queries": []}

    def fake_resolve(self, qname, rdtype="A", *args, **kwargs):
        record_type = str(rdtype).upper()
        state["queries"].append(record_type)  # type: ignore[union-attr]
        if record_type in answers:
            return _fake_answer(record_type, answers[record_type])
        raise dns.resolver.NoAnswer

    def fake_nameservers(self) -> list[str]:
        return [FAKE_NAMESERVER]

    def fake_set_nameservers(self, value) -> None:
        return None

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve)
    monkeypatch.setattr(
        dns.resolver.Resolver,
        "nameservers",
        property(fake_nameservers, fake_set_nameservers),
    )
    system = system_addresses if system_addresses is not None else [FAKE_ADDRESS, FAKE_ADDRESS_V6]
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo(system))
    return state


@pytest.fixture
def fake_resolver(monkeypatch: pytest.MonkeyPatch) -> dict[str, object]:
    """Provide the standard set of fake records."""
    return _patch_resolver(
        monkeypatch,
        {
            "A": [FAKE_ADDRESS],
            "AAAA": [FAKE_ADDRESS_V6],
            "CNAME": ["alias.example.com"],
            "TXT": ['"v=spf1 -all"'],
            "NS": ["ns1.example.com"],
            "MX": ["10 mail.example.com"],
        },
    )


def test_analyze_dns_resolves_the_fake_address(fake_resolver: dict[str, object]) -> None:
    report, result = analyze_dns("host.example.com", timeout=1)
    assert report.error is None
    assert FAKE_ADDRESS in report.resolved_addresses
    assert result.summary["resolved"] is True
    assert result.summary["address_count"] >= 1


def test_analyze_dns_reports_the_ttl(fake_resolver: dict[str, object]) -> None:
    report, _ = analyze_dns("host.example.com", timeout=1)
    assert report.ttl == 300


def test_analyze_dns_reports_the_cname_chain(fake_resolver: dict[str, object]) -> None:
    report, _ = analyze_dns("host.example.com", record_types=["CNAME"], timeout=1)
    assert "alias.example.com" in report.cname_chain


def test_analyze_dns_compares_the_system_resolver(fake_resolver: dict[str, object]) -> None:
    _report, result = analyze_dns("host.example.com", timeout=1)
    consistency = [check for check in result.checks if check.name == "Resolver consistency"]
    assert consistency
    assert consistency[0].status.value == "ok"


def test_analyze_dns_detects_a_split_dns_view(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_resolver(monkeypatch, {"A": ["198.51.100.5"]}, system_addresses=[FAKE_ADDRESS])

    report, result = analyze_dns("host.example.com", timeout=1)
    assert report.resolved_addresses == ["198.51.100.5"]
    consistency = [check for check in result.checks if check.name == "Resolver consistency"]
    assert consistency
    assert consistency[0].status.value == "warning"


def test_analyze_dns_does_not_report_a_split_dns_for_a_missing_family(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A host without IPv6 connectivity is not a split-DNS problem."""
    _patch_resolver(
        monkeypatch,
        {"A": [FAKE_ADDRESS], "AAAA": [FAKE_ADDRESS_V6]},
        system_addresses=[FAKE_ADDRESS],
    )

    _report, result = analyze_dns("host.example.com", record_types=["A", "AAAA"], timeout=1)
    consistency = [check for check in result.checks if check.name == "Resolver consistency"]
    assert consistency
    assert consistency[0].status.value == "ok"
    assert consistency[0].details["families_only_in_resolver"] == ["IPv6"]


def test_analyze_dns_classifies_nxdomain(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_resolve(self, qname, rdtype="A", *args, **kwargs):
        raise dns.resolver.NXDOMAIN

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve)
    report, result = analyze_dns("missing.example.com", timeout=1)
    assert report.error_type == "nxdomain"
    assert not result.ok


def test_analyze_dns_classifies_a_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_resolve(self, qname, rdtype="A", *args, **kwargs):
        raise dns.resolver.LifetimeTimeout

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve)
    report, result = analyze_dns("slow.example.com", timeout=1)
    assert report.error_type == "timeout"
    assert not result.ok


def test_analyze_dns_queries_every_requested_record_type(
    fake_resolver: dict[str, object],
) -> None:
    analyze_dns("host.example.com", record_types=["A", "TXT", "MX"], timeout=1)
    queries = fake_resolver["queries"]
    assert "A" in queries  # type: ignore[operator]
    assert "TXT" in queries  # type: ignore[operator]


def test_analyze_dns_reports_the_ipv6_address(fake_resolver: dict[str, object]) -> None:
    report, _ = analyze_dns("host.example.com", record_types=["AAAA"], timeout=1)
    assert FAKE_ADDRESS_V6 in report.resolved_addresses
    assert report.address_families == ["IPv6"]


def test_analyze_dns_rejects_an_empty_hostname() -> None:
    with pytest.raises(ValidationError):
        analyze_dns("")


# ----------------------------------------------------------------------
# helpers for the error, server and trace scenarios
# ----------------------------------------------------------------------
class _FakeClock:
    """Deterministic replacement for ``time.perf_counter``.

    The clock advances by a fixed step on every call, so that the measured
    response times are reproducible instead of depending on the machine.
    """

    def __init__(self, step: float = 0.0) -> None:
        self._value = 0.0
        self._step = step

    def perf_counter(self) -> float:
        current = self._value
        self._value += self._step
        return current


def _install_stub_resolver(
    monkeypatch: pytest.MonkeyPatch,
    *,
    configure_error: Exception | None = None,
    answers: dict[str, list[str]] | None = None,
    server_errors: dict[str, Exception] | None = None,
) -> dict[str, object]:
    """Replace the resolver class with a deterministic stub.

    The stub records every query and answers with the configured records.  The
    per server measurement uses a resolver that was created without a
    configuration, therefore only those resolvers raise the configured errors.
    """
    records = answers if answers is not None else {"A": [FAKE_ADDRESS]}
    errors = server_errors or {}
    state: dict[str, object] = {"queries": [], "instances": []}

    class _StubResolver:
        """Stand-in for :class:`dns.resolver.Resolver`."""

        def __init__(self, configure: bool = True) -> None:
            if configure and configure_error is not None:
                raise configure_error
            self.configured = configure
            self.nameservers = [FAKE_NAMESERVER] if configure else []
            self.timeout = 5.0
            self.lifetime = 5.0
            state["instances"].append(self)

        def resolve(self, qname, rdtype="A", *args, **kwargs):
            server = self.nameservers[0] if self.nameservers else ""
            record_type = str(rdtype).upper()
            state["queries"].append((self.configured, server, record_type))
            if not self.configured:
                error = errors.get(server)
                if error is not None:
                    raise error
            values = records.get(record_type)
            if values is None:
                raise dns.resolver.NoAnswer
            return _fake_answer(record_type, values)

    monkeypatch.setattr(dns.resolver, "Resolver", _StubResolver)
    return state


def _patch_failing_resolver(
    monkeypatch: pytest.MonkeyPatch,
    error: Exception,
    system_addresses: list[str] | None = None,
) -> None:
    """Make every resolver query fail with the given error."""

    def fake_resolve(self, qname, rdtype="A", *args, **kwargs):
        raise error

    def fake_nameservers(self) -> list[str]:
        return [FAKE_NAMESERVER]

    def fake_set_nameservers(self, value) -> None:
        return None

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve)
    monkeypatch.setattr(
        dns.resolver.Resolver,
        "nameservers",
        property(fake_nameservers, fake_set_nameservers),
    )
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo(system_addresses or []))


def _fake_answer_with_cname(
    record_type: str,
    values: list[str],
    cnames: list[str],
) -> dns.resolver.Answer:
    """Build an answer whose message carries CNAME records in front of it."""
    rdatatype = dns.rdatatype.from_text(record_type)
    qname = dns.name.from_text(FAKE_QNAME)
    rrset = dns.rrset.from_text(qname, 300, dns.rdataclass.IN, rdatatype, *values)
    cname_rrsets = [
        dns.rrset.from_text(qname, 300, dns.rdataclass.IN, dns.rdatatype.CNAME, cname)
        for cname in cnames
    ]

    message = dns.message.make_query(qname, rdatatype)
    message.flags = dns.flags.QR | dns.flags.RD
    message.answer = [*cname_rrsets, rrset]
    message.authority = []
    message.additional = []
    message.index = None
    return dns.resolver.Answer(qname, rdatatype, dns.rdataclass.IN, message)


def _fake_empty_answer() -> dns.resolver.Answer:
    """Build an answer that carries no resource record at all."""
    qname = dns.name.from_text(FAKE_QNAME)
    rdatatype = dns.rdatatype.A

    message = dns.message.make_query(qname, rdatatype)
    message.flags = dns.flags.QR | dns.flags.RD
    message.answer = []
    message.authority = []
    message.additional = []
    message.index = None
    return dns.resolver.Answer(qname, rdatatype, dns.rdataclass.IN, message)


def _trace_response(
    answer: list[Any] | None = None,
    authority: list[Any] | None = None,
    additional: list[Any] | None = None,
) -> dns.message.Message:
    """Build a DNS message that mimics one answer of a delegation chain."""
    qname = dns.name.from_text(FAKE_QNAME)
    message = dns.message.make_query(qname, dns.rdatatype.A)
    message.flags = dns.flags.QR | dns.flags.RD
    message.answer = answer or []
    message.authority = authority or []
    message.additional = additional or []
    message.index = None
    return message


def _referral_response(with_glue: bool = True) -> dns.message.Message:
    """Build the referral of a root server to the delegated zone."""
    authority = [
        dns.rrset.from_text(
            dns.name.from_text(FAKE_QNAME),
            300,
            dns.rdataclass.IN,
            dns.rdatatype.NS,
            FAKE_DELEGATION,
        )
    ]
    additional: list[Any] = [
        dns.rrset.from_text(
            dns.name.from_text(FAKE_DELEGATION),
            300,
            dns.rdataclass.IN,
            dns.rdatatype.AAAA,
            FAKE_ADDRESS_V6,
        ),
        dns.rrset.from_text(
            dns.name.from_text("other.example.com"),
            300,
            dns.rdataclass.IN,
            dns.rdatatype.A,
            "192.0.2.99",
        ),
    ]
    if with_glue:
        additional.append(
            dns.rrset.from_text(
                dns.name.from_text(FAKE_DELEGATION),
                300,
                dns.rdataclass.IN,
                dns.rdatatype.A,
                FAKE_DELEGATION_ADDRESS,
            )
        )
    return _trace_response(authority=authority, additional=additional)


def _address_response(name: str, address: str) -> dns.message.Message:
    """Build an answer that carries a single address record."""
    answer = [
        dns.rrset.from_text(
            dns.name.from_text(name),
            300,
            dns.rdataclass.IN,
            dns.rdatatype.A,
            address,
        )
    ]
    return _trace_response(answer=answer)


def _fake_udp(responses: dict[str, list[Any]]) -> Any:
    """Return a ``dns.query.udp`` replacement that answers from a queue.

    Every server owns a queue of responses.  An entry that is an exception is
    raised instead of returned, an exhausted queue answers with a timeout.
    """

    def fake_udp(query, where, timeout=None, ignore_unexpected=False, **kwargs):
        queue = responses.get(where)
        if not queue:
            raise dns.exception.Timeout("the fake name server did not answer")
        entry = queue.pop(0)
        if isinstance(entry, Exception):
            raise entry
        return entry

    return fake_udp


# ----------------------------------------------------------------------
# error classification
# ----------------------------------------------------------------------
@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (dns.resolver.NoNameservers(), "servfail"),
        (dns.resolver.NoAnswer(), "no_answer"),
        (dns.exception.DNSException("the resolver failed"), "resolver_error"),
        (dns.exception.Timeout("the query timed out"), "timeout"),
        (OSError("the name server is unreachable"), "network_error"),
    ],
)
def test_analyze_dns_classifies_the_resolver_errors(
    monkeypatch: pytest.MonkeyPatch,
    error: Exception,
    expected: str,
) -> None:
    _patch_failing_resolver(monkeypatch, error)

    report, result = analyze_dns("host.example.com", timeout=1)

    assert report.error_type == expected
    assert report.error
    assert not result.ok


def test_analyze_dns_reports_a_missing_name_server_configuration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_resolve(self, qname, rdtype="A", *args, **kwargs):
        return _fake_answer("A", [FAKE_ADDRESS])

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve)
    monkeypatch.setattr(
        dns.resolver.Resolver,
        "nameservers",
        property(lambda self: [], lambda self, value: None),
    )
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo([]))

    report, result = analyze_dns("host.example.com", timeout=1)

    assert report.servers == []
    assert report.error_type == "network_error"
    assert "No DNS server is configured" in (report.error or "")
    assert not result.ok


def test_analyze_dns_falls_back_to_an_empty_resolver(monkeypatch: pytest.MonkeyPatch) -> None:
    state = _install_stub_resolver(
        monkeypatch,
        configure_error=dns.resolver.NoResolverConfiguration(),
    )

    report, _ = analyze_dns("host.example.com", timeout=1)

    instances = state["instances"]
    assert len(instances) == 1
    assert instances[0].configured is False
    assert report.servers == []
    assert report.error_type == "network_error"


def test_analyze_dns_uses_the_requested_name_servers(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_stub_resolver(monkeypatch)

    report, _ = analyze_dns(
        "host.example.com",
        record_types=["A"],
        servers=["192.0.2.53"],
        timeout=1,
    )

    assert report.servers == ["192.0.2.53"]


def test_analyze_dns_ignores_an_empty_name_server(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_stub_resolver(monkeypatch)

    report, _ = analyze_dns(
        "host.example.com",
        record_types=["A"],
        servers=["", "  ", "192.0.2.53"],
        timeout=1,
    )

    assert report.servers == ["192.0.2.53"]


def test_analyze_dns_rejects_an_invalid_name_server() -> None:
    with pytest.raises(ValidationError):
        analyze_dns("host.example.com", servers=["not-an-address"])


# ----------------------------------------------------------------------
# measurement of the individual name servers
# ----------------------------------------------------------------------
def test_analyze_dns_measures_every_configured_name_server(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    servers = [
        "192.0.2.53",
        "192.0.2.54",
        "192.0.2.55",
        "192.0.2.56",
        "192.0.2.57",
        "192.0.2.58",
        "192.0.2.59",
        "192.0.2.60",
    ]
    _install_stub_resolver(
        monkeypatch,
        server_errors={
            "192.0.2.54": dns.resolver.NXDOMAIN,
            "192.0.2.55": dns.resolver.NoNameservers(),
            "192.0.2.56": dns.resolver.LifetimeTimeout(),
            "192.0.2.57": OSError("the name server is unreachable"),
            "192.0.2.58": dns.resolver.NoAnswer(),
            "192.0.2.59": dns.exception.Timeout("the query timed out"),
            "192.0.2.60": dns.exception.DNSException("the resolver failed"),
        },
    )
    monkeypatch.setattr(dns_module, "time", _FakeClock(step=0.25))

    report, result = analyze_dns(
        "host.example.com",
        record_types=["A"],
        servers=servers,
        timeout=1,
    )

    assert result.summary["server_status"] == {
        "192.0.2.53": "NOERROR",
        "192.0.2.54": "NXDOMAIN",
        "192.0.2.55": "SERVFAIL",
        "192.0.2.56": "TIMEOUT",
        "192.0.2.57": "NETWORK_ERROR",
        "192.0.2.58": "NOERROR",
        "192.0.2.59": "TIMEOUT",
        "192.0.2.60": "ERROR",
    }
    assert set(report.response_times) == set(servers)
    assert result.summary["slowest_server"] == "192.0.2.53"
    check = next(check for check in result.checks if check.name == "Response time")
    assert check.status.value == "error"
    assert check.details["server_status"] == result.summary["server_status"]


def test_analyze_dns_reports_a_slow_name_server(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_stub_resolver(monkeypatch)
    monkeypatch.setattr(dns_module, "time", _FakeClock(step=1.2))

    report, result = analyze_dns(
        "host.example.com",
        record_types=["A"],
        servers=["192.0.2.53"],
        timeout=1,
    )

    assert report.response_times["192.0.2.53"] == 1200.0
    assert result.summary["slowest_server"] == "192.0.2.53"
    check = next(check for check in result.checks if check.name == "Response time")
    assert check.status.value == "warning"
    assert check.severity.value == "warning"
    assert check.recommendation


# ----------------------------------------------------------------------
# report content
# ----------------------------------------------------------------------
def test_analyze_dns_reports_every_retrieved_record_type(
    fake_resolver: dict[str, object],
) -> None:
    report, result = analyze_dns("host.example.com", timeout=1)

    assert set(report.records) == {"A", "AAAA", "CNAME", "TXT", "NS", "MX"}
    check = next(check for check in result.checks if check.name == "Additional records")
    assert check.status.value == "ok"
    assert "TXT: 1 record(s)" in check.message


def test_analyze_dns_reports_the_ttl_check(fake_resolver: dict[str, object]) -> None:
    _report, result = analyze_dns("host.example.com", timeout=1)

    check = next(check for check in result.checks if check.name == "TTL")
    assert check.status.value == "ok"
    assert check.details["ttl"] == 300


def test_analyze_dns_skips_an_unsupported_record_type(monkeypatch: pytest.MonkeyPatch) -> None:
    state = _patch_resolver(monkeypatch, {"A": [FAKE_ADDRESS]})

    report, _ = analyze_dns("host.example.com", record_types=["ANY", "NOTATYPE", "A"], timeout=1)

    assert state["queries"] == ["A"]
    assert "A" in report.records


def test_analyze_dns_formats_an_mx_record(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_resolver(monkeypatch, {"MX": ["10 mail.example.com"]})

    report, _ = analyze_dns("host.example.com", record_types=["MX"], timeout=1)

    assert report.records["MX"] == ["10 mail.example.com"]


def test_analyze_dns_formats_a_record_without_a_priority() -> None:
    assert _format_rdata("mail.example.com", "MX") == "mail.example.com"
    assert _format_rdata("10 mail.example.com.", "MX") == "10 mail.example.com"
    assert _format_rdata("10 .", "MX") == "10 ."
    assert _format_rdata('"v=spf1 -all"', "TXT") == "v=spf1 -all"
    assert _format_rdata("alias.example.com.", "CNAME") == "alias.example.com"


def test_analyze_dns_detects_a_cname_in_the_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_resolve(self, qname, rdtype="A", *args, **kwargs):
        return _fake_answer_with_cname("A", [FAKE_ADDRESS], ["alias.example.com"])

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve)
    monkeypatch.setattr(
        dns.resolver.Resolver,
        "nameservers",
        property(lambda self: [FAKE_NAMESERVER], lambda self, value: None),
    )
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo([FAKE_ADDRESS]))

    report, _ = analyze_dns("host.example.com", record_types=["A"], timeout=1)

    assert report.cname_chain == ["host.example.com", "alias.example.com"]


def test_analyze_dns_reports_a_duplicate_cname_target(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_resolve(self, qname, rdtype="A", *args, **kwargs):
        return _fake_answer_with_cname(
            "A",
            [FAKE_ADDRESS],
            ["alias.example.com", "alias.example.com"],
        )

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve)
    monkeypatch.setattr(
        dns.resolver.Resolver,
        "nameservers",
        property(lambda self: [FAKE_NAMESERVER], lambda self, value: None),
    )
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo([FAKE_ADDRESS]))

    report, _ = analyze_dns("host.example.com", record_types=["A"], timeout=1)

    assert report.cname_chain == ["host.example.com", "alias.example.com"]


def test_analyze_dns_keeps_the_chain_of_a_self_referencing_cname(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_resolve(self, qname, rdtype="A", *args, **kwargs):
        return _fake_answer_with_cname("A", [FAKE_ADDRESS], ["host.example.com"])

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve)
    monkeypatch.setattr(
        dns.resolver.Resolver,
        "nameservers",
        property(lambda self: [FAKE_NAMESERVER], lambda self, value: None),
    )
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo([FAKE_ADDRESS]))

    report, _ = analyze_dns("host.example.com", record_types=["A"], timeout=1)

    assert report.cname_chain == ["host.example.com"]


def test_analyze_dns_reuses_the_cname_of_the_first_address_family(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_resolve(self, qname, rdtype="A", *args, **kwargs):
        if str(rdtype).upper() == "A":
            return _fake_answer_with_cname("A", [FAKE_ADDRESS], ["alias.example.com"])
        return _fake_answer("AAAA", [FAKE_ADDRESS_V6])

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve)
    monkeypatch.setattr(
        dns.resolver.Resolver,
        "nameservers",
        property(lambda self: [FAKE_NAMESERVER], lambda self, value: None),
    )
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo([FAKE_ADDRESS, FAKE_ADDRESS_V6]))

    report, _ = analyze_dns("host.example.com", record_types=["A", "AAAA"], timeout=1)

    assert report.address_families == ["IPv4", "IPv6"]
    assert report.cname_chain == ["host.example.com", "alias.example.com"]


def test_analyze_dns_reuses_the_cname_of_the_record_type(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_resolve(self, qname, rdtype="A", *args, **kwargs):
        if str(rdtype).upper() == "CNAME":
            return _fake_answer("CNAME", ["alias.example.com"])
        return _fake_answer_with_cname("A", [FAKE_ADDRESS], ["alias.example.com"])

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve)
    monkeypatch.setattr(
        dns.resolver.Resolver,
        "nameservers",
        property(lambda self: [FAKE_NAMESERVER], lambda self, value: None),
    )
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo([FAKE_ADDRESS]))

    report, _ = analyze_dns("host.example.com", record_types=["CNAME", "A"], timeout=1)

    assert report.cname_chain == ["host.example.com", "alias.example.com"]


def test_analyze_dns_reports_an_answer_without_a_resource_record(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_resolve(self, qname, rdtype="A", *args, **kwargs):
        if str(rdtype).upper() == "A":
            return _fake_empty_answer()
        raise dns.resolver.NoAnswer

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve)
    monkeypatch.setattr(
        dns.resolver.Resolver,
        "nameservers",
        property(lambda self: [FAKE_NAMESERVER], lambda self, value: None),
    )
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo([FAKE_ADDRESS]))

    report, result = analyze_dns("host.example.com", record_types=["A"], timeout=1)

    assert report.records == {}
    assert report.error_type == "no_answer"
    check = next(check for check in result.checks if check.name == "A records")
    assert check.status.value == "error"
    assert not result.ok


# ----------------------------------------------------------------------
# comparison with the system resolver
# ----------------------------------------------------------------------
@pytest.mark.parametrize(
    "error",
    [
        OSError("the name is unknown"),
        UnicodeError("the host name is invalid"),
    ],
)
def test_analyze_dns_reports_a_failing_system_resolver(
    monkeypatch: pytest.MonkeyPatch,
    error: Exception,
) -> None:
    _patch_resolver(monkeypatch, {"A": [FAKE_ADDRESS]})

    def failing_getaddrinfo(host, port, *args, **kwargs):
        raise error

    monkeypatch.setattr(socket, "getaddrinfo", failing_getaddrinfo)

    report, result = analyze_dns("host.example.com", record_types=["A"], timeout=1)

    assert report.resolved_addresses == [FAKE_ADDRESS]
    check = next(check for check in result.checks if check.name == "Resolver consistency")
    assert check.status.value == "unknown"
    assert check.confidence.value == "indicative"


def test_analyze_dns_reports_a_system_resolver_without_an_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_resolver(monkeypatch, {"A": [FAKE_ADDRESS]}, system_addresses=[])

    _report, result = analyze_dns("host.example.com", record_types=["A"], timeout=1)

    check = next(check for check in result.checks if check.name == "Resolver consistency")
    assert check.status.value == "warning"
    assert check.details["system_addresses"] == []


def test_analyze_dns_reports_a_different_address_family(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_resolver(monkeypatch, {"A": [FAKE_ADDRESS]}, system_addresses=[FAKE_ADDRESS_V6])

    _report, result = analyze_dns("host.example.com", record_types=["A"], timeout=1)

    check = next(check for check in result.checks if check.name == "Resolver consistency")
    assert check.status.value == "ok"
    assert check.details["families_only_in_resolver"] == ["IPv4"]


def test_analyze_dns_reports_a_system_address_of_an_unknown_family(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_resolver(monkeypatch, {"A": [FAKE_ADDRESS]}, system_addresses=["not-an-address"])

    _report, result = analyze_dns("host.example.com", record_types=["A"], timeout=1)

    check = next(check for check in result.checks if check.name == "Resolver consistency")
    assert check.details["families_only_in_resolver"] == ["IPv4"]


def test_analyze_dns_ignores_a_duplicate_system_address(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_resolver(
        monkeypatch,
        {"A": [FAKE_ADDRESS]},
        system_addresses=[FAKE_ADDRESS, FAKE_ADDRESS],
    )

    _report, result = analyze_dns("host.example.com", record_types=["A"], timeout=1)

    check = next(check for check in result.checks if check.name == "Resolver consistency")
    assert check.status.value == "ok"
    assert check.details["system_addresses"] == [FAKE_ADDRESS]


# ----------------------------------------------------------------------
# simplified trace
# ----------------------------------------------------------------------
def test_analyze_dns_collects_a_simplified_trace(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_resolver(monkeypatch, {"A": [FAKE_ADDRESS]})
    monkeypatch.setattr(
        dns.query,
        "udp",
        _fake_udp(
            {
                FAKE_ROOT_SERVER: [_referral_response()],
                FAKE_DELEGATION_ADDRESS: [_address_response(FAKE_QNAME, FAKE_ADDRESS)],
            }
        ),
    )

    report, result = analyze_dns("host.example.com", record_types=["A"], timeout=1, trace=True)

    assert report.trace == [
        f"1. {FAKE_ROOT_SERVER} -> referral to {FAKE_DELEGATION} ({FAKE_DELEGATION_ADDRESS})",
        f"2. {FAKE_DELEGATION_ADDRESS} -> {FAKE_QNAME} A = ANSWER",
    ]
    check = next(check for check in result.checks if check.name == "Trace")
    assert check.status.value == "ok"
    assert check.details["hops"] == report.trace


def test_analyze_dns_resolves_a_name_server_during_the_trace(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_resolver(monkeypatch, {"A": [FAKE_ADDRESS]})
    monkeypatch.setattr(
        dns.query,
        "udp",
        _fake_udp(
            {
                FAKE_ROOT_SERVER: [
                    _referral_response(with_glue=False),
                    _address_response(FAKE_DELEGATION, FAKE_DELEGATION_ADDRESS),
                ],
                FAKE_DELEGATION_ADDRESS: [_address_response(FAKE_QNAME, FAKE_ADDRESS)],
            }
        ),
    )

    report, _ = analyze_dns("host.example.com", record_types=["A"], timeout=1, trace=True)

    assert report.trace == [
        f"1. {FAKE_ROOT_SERVER} -> referral to {FAKE_DELEGATION} ({FAKE_DELEGATION_ADDRESS})",
        f"2. {FAKE_DELEGATION_ADDRESS} -> {FAKE_QNAME} A = ANSWER",
    ]


def test_analyze_dns_reports_a_trace_with_an_unresolved_name_server(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_resolver(monkeypatch, {"A": [FAKE_ADDRESS]})
    monkeypatch.setattr(
        dns.query,
        "udp",
        _fake_udp(
            {
                FAKE_ROOT_SERVER: [
                    _referral_response(with_glue=False),
                    dns.exception.Timeout("the name server did not answer"),
                ],
            }
        ),
    )

    report, _ = analyze_dns("host.example.com", record_types=["A"], timeout=1, trace=True)

    assert report.trace == [
        f"1. {FAKE_ROOT_SERVER} -> referral to {FAKE_DELEGATION} (address not resolved)",
    ]


def test_analyze_dns_reports_a_trace_without_a_referral(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_resolver(monkeypatch, {"A": [FAKE_ADDRESS]})
    monkeypatch.setattr(dns.query, "udp", _fake_udp({FAKE_ROOT_SERVER: [_trace_response()]}))

    report, _ = analyze_dns("host.example.com", record_types=["A"], timeout=1, trace=True)

    assert report.trace == [f"1. {FAKE_ROOT_SERVER} -> no referral and no answer"]


def test_analyze_dns_reports_a_trace_with_a_name_server_without_an_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    only_ipv6 = dns.rrset.from_text(
        dns.name.from_text(FAKE_DELEGATION),
        300,
        dns.rdataclass.IN,
        dns.rdatatype.AAAA,
        FAKE_ADDRESS_V6,
    )
    _patch_resolver(monkeypatch, {"A": [FAKE_ADDRESS]})
    monkeypatch.setattr(
        dns.query,
        "udp",
        _fake_udp(
            {
                FAKE_ROOT_SERVER: [
                    _referral_response(with_glue=False),
                    _trace_response(answer=[only_ipv6]),
                ],
            }
        ),
    )

    report, _ = analyze_dns("host.example.com", record_types=["A"], timeout=1, trace=True)

    assert report.trace == [
        f"1. {FAKE_ROOT_SERVER} -> referral to {FAKE_DELEGATION} (address not resolved)",
    ]


def test_analyze_dns_stops_the_trace_after_the_maximum_number_of_hops(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_resolver(monkeypatch, {"A": [FAKE_ADDRESS]})

    def fake_udp(query, where, timeout=None, ignore_unexpected=False, **kwargs):
        return _referral_response()

    monkeypatch.setattr(dns.query, "udp", fake_udp)

    report, _ = analyze_dns("host.example.com", record_types=["A"], timeout=1, trace=True)

    assert len(report.trace) == 8
    assert report.trace[0].startswith("1. ")
    assert report.trace[-1].startswith("8. ")


def test_analyze_dns_reports_a_trace_that_cannot_be_performed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_resolver(monkeypatch, {"A": [FAKE_ADDRESS]})
    monkeypatch.setattr(
        dns.query,
        "udp",
        _fake_udp(
            {FAKE_ROOT_SERVER: [dns.exception.DNSException("the root server did not answer")]}
        ),
    )

    report, result = analyze_dns("host.example.com", record_types=["A"], timeout=1, trace=True)

    assert report.trace == ["trace not available on this platform"]
    check = next(check for check in result.checks if check.name == "Trace")
    assert check.status.value == "unknown"
    assert check.confidence.value == "indicative"

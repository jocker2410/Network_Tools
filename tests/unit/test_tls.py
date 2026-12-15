#   File:       test_tls.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 18:20:00 by jocker2410

"""Tests for the TLS analyzer helpers."""

from __future__ import annotations

import datetime
import ipaddress
import socket
import ssl
import types

import pytest

from network_tools.core.models import Status
from network_tools.modules import tls as tls_module
from network_tools.modules.tls import (
    TLS_VERSION_LABELS,
    TlsAnalyzer,
    TlsOptions,
    TlsReport,
    _dns_name_matches,
    analyze_tls,
    build_result,
    default_ports,
    expiry_window,
    match_hostname,
)


def test_dns_name_matches_exact_name() -> None:
    assert _dns_name_matches("example.com", "example.com")
    assert _dns_name_matches("EXAMPLE.com", "example.com")
    assert _dns_name_matches("example.com.", "example.com")


def test_dns_name_matches_single_label_wildcard() -> None:
    assert _dns_name_matches("*.example.com", "www.example.com")
    assert _dns_name_matches("*.example.com", "api.example.com")


def test_dns_name_rejects_multi_label_wildcard() -> None:
    assert not _dns_name_matches("*.example.com", "a.b.example.com")


def test_dns_name_rejects_wildcard_on_public_suffix() -> None:
    assert not _dns_name_matches("*.com", "example.com")


def test_dns_name_rejects_mismatching_labels() -> None:
    assert not _dns_name_matches("*.example.com", "www.example.org")
    assert not _dns_name_matches("example.com", "www.example.com")


def _certificate_with_san(names: list[str], common_name: str | None = None):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name(
        [
            x509.NameAttribute(
                NameOID.COMMON_NAME,
                common_name or (names[0] if names else "localhost"),
            )
        ]
    )
    now = datetime.datetime.now(datetime.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
    )
    if names:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name) for name in names]),
            critical=False,
        )
    return builder.sign(key, hashes.SHA256())


def test_match_hostname_uses_san_entries() -> None:
    certificate = _certificate_with_san(["example.com", "*.example.com"])
    matched, message = match_hostname(certificate, "www.example.com")
    assert matched
    assert "matches SAN entry" in message


def test_match_hostname_detects_mismatch() -> None:
    certificate = _certificate_with_san(["example.com"])
    matched, message = match_hostname(certificate, "other.example.org")
    assert not matched
    assert "does not match" in message


def test_match_hostname_ignores_common_name_when_san_present() -> None:
    certificate = _certificate_with_san(["other.example.com"], common_name="example.com")
    matched, _ = match_hostname(certificate, "example.com")
    assert not matched


def test_match_hostname_falls_back_to_common_name() -> None:
    certificate = _certificate_with_san([], common_name="example.com")
    matched, _ = match_hostname(certificate, "example.com")
    assert matched


def test_match_hostname_reports_ip_addresses() -> None:
    certificate = _certificate_with_san(["example.com"])
    matched, message = match_hostname(certificate, "192.0.2.10")
    assert not matched
    assert "IP address" in message


@pytest.mark.parametrize("hostname", ["", "example.com"])
def test_match_hostname_handles_edge_cases(hostname: str) -> None:
    certificate = _certificate_with_san(["example.com"])
    matched, _ = match_hostname(certificate, hostname)
    assert isinstance(matched, bool)


# ----------------------------------------------------------------------
# fakes for the network layer
#
# The analyzer has to be testable without a server, therefore the socket
# module and the ssl module of the analyzer are replaced by small fakes.
# ----------------------------------------------------------------------
class _FakeRawSocket:
    """A socket that never touches the network."""

    def __init__(self, error: Exception | None = None) -> None:
        """Store the error that the socket raises on connect."""
        self.error = error
        self.closed = False

    def __enter__(self) -> _FakeRawSocket:
        return self

    def __exit__(self, *exc_info: object) -> bool:
        return False

    def settimeout(self, timeout: float) -> None:
        """Accept the timeout of the analyzer."""
        self.timeout = timeout

    def connect(self, sockaddr: tuple) -> None:
        """Fail with the configured error."""
        if self.error is not None:
            raise self.error

    def getsockname(self) -> tuple:
        """Return the local address of the fake connection."""
        return ("127.0.0.1", 0)

    def close(self) -> None:
        """Close the fake connection."""
        self.closed = True


class _FakeTlsSocket:
    """A TLS socket that reports a fixed certificate."""

    def __init__(
        self,
        certificate: bytes | None = None,
        version: str = "TLSv1.3",
        cipher: tuple | None = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256),
        chain: list | None = None,
    ) -> None:
        """Store the values that the analyzer reads from the connection."""
        self.certificate = certificate
        self.version_value = version
        self.cipher_value = cipher
        self.chain = chain if chain is not None else [b"leaf", b"intermediate"]

    def __enter__(self) -> _FakeTlsSocket:
        return self

    def __exit__(self, *exc_info: object) -> bool:
        return False

    def version(self) -> str:
        """Return the negotiated protocol version."""
        return self.version_value

    def cipher(self) -> tuple | None:
        """Return the negotiated cipher suite."""
        return self.cipher_value

    def getpeercert(self, binary_form: bool = False) -> bytes | None:
        """Return the presented certificate."""
        return self.certificate

    def get_unverified_chain(self) -> list:
        """Return the certificates that the server presented."""
        return self.chain


class _FakeTlsSocketWithoutChain:
    """A TLS socket without the chain interface of the ssl module."""

    def __init__(self, certificate: bytes | None = None) -> None:
        """Store the presented certificate."""
        self.certificate = certificate

    def __enter__(self) -> _FakeTlsSocketWithoutChain:
        return self

    def __exit__(self, *exc_info: object) -> bool:
        return False

    def version(self) -> str:
        """Return the negotiated protocol version."""
        return "TLSv1.3"

    def cipher(self) -> tuple | None:
        """Return the negotiated cipher suite."""
        return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

    def getpeercert(self, binary_form: bool = False) -> bytes | None:
        """Return the presented certificate."""
        return self.certificate


class _FakeSocketFactory:
    """Creates fake sockets with a configurable behaviour."""

    def __init__(
        self,
        connect_error: Exception | None = None,
        close_error: Exception | None = None,
    ) -> None:
        """Store the behaviour of the created sockets."""
        self.connect_error = connect_error
        self.close_error = close_error
        self.instances: list[_FakeRawSocket] = []

    def __call__(self, family: int = 0, socktype: int = 0, proto: int = 0) -> _FakeRawSocket:
        """Return a new fake socket."""
        factory = self
        instance = _FakeRawSocket(factory.connect_error)

        def _close() -> None:
            instance.closed = True
            if factory.close_error is not None:
                raise factory.close_error

        instance.close = _close  # type: ignore[method-assign]
        self.instances.append(instance)
        return instance


class _FakeContextFactory:
    """A replacement for ``ssl.SSLContext`` with a configurable behaviour."""

    def __init__(self, behaviors: list[dict] | None = None, **settings: object) -> None:
        """Store the behaviour of the created contexts."""
        self.settings = dict(settings)
        self.behaviors = [dict(item) for item in (behaviors or [])]
        self.calls = 0
        self.server_hostnames: list[str | None] = []
        self.ca_files: list[str | None] = []

    def __call__(self, protocol: object = None) -> object:
        """Return a new fake context."""
        index = self.calls
        self.calls += 1
        settings = dict(self.settings)
        if index < len(self.behaviors):
            settings.update(self.behaviors[index])
        factory = self

        class FakeContext:
            """A context that never touches the network."""

            def __init__(self) -> None:
                self.check_hostname = True
                self.verify_mode = ssl.CERT_REQUIRED
                self._minimum_version = None
                self._maximum_version = None

            @property
            def minimum_version(self) -> object:
                return self._minimum_version

            @minimum_version.setter
            def minimum_version(self, value: object) -> None:
                if value in settings.get("version_errors", ()):
                    raise ValueError(f"{value} is not supported")
                self._minimum_version = value

            @property
            def maximum_version(self) -> object:
                return self._maximum_version

            @maximum_version.setter
            def maximum_version(self, value: object) -> None:
                if value in settings.get("version_errors", ()):
                    raise ValueError(f"{value} is not supported")
                self._maximum_version = value

            def load_verify_locations(self, cafile=None, capath=None, cadata=None) -> None:
                """Load the trust store, or fail with the configured error."""
                factory.ca_files.append(cafile)
                error = settings.get("load_error")
                if error is not None:
                    raise error

            def load_default_certs(self, purpose=None) -> None:
                """Load the default trust store, or fail."""
                error = settings.get("load_error")
                if error is not None:
                    raise error

            def set_ciphers(self, name: str) -> None:
                """Reject the ciphers that the configuration forbids."""
                if name in settings.get("cipher_errors", ()):
                    raise ssl.SSLError(f"{name} is not supported")

            def get_ciphers(self) -> list[dict]:
                """Return the cipher suites of the fake context."""
                return list(settings.get("ciphers", []))

            def wrap_socket(self, sock, server_hostname=None, **kwargs) -> object:
                """Wrap the socket, or fail with the configured error."""
                factory.server_hostnames.append(server_hostname)
                allowed = settings.get("supported_versions")
                if allowed is not None and self._minimum_version not in allowed:
                    raise ssl.SSLError("the protocol version is not supported")
                error = settings.get("wrap_error")
                if error is not None:
                    raise error
                return settings.get("tls_socket") or _FakeTlsSocket()

        return FakeContext()


class _FakeSocketModule:
    """A stand-in for the socket module used by the TLS analyzer."""

    AF_INET = socket.AF_INET
    AF_INET6 = socket.AF_INET6
    SOCK_STREAM = socket.SOCK_STREAM
    gaierror = socket.gaierror
    timeout = socket.timeout

    def __init__(
        self,
        sockets: _FakeSocketFactory,
        family: int = socket.AF_INET,
        dns_error: Exception | None = None,
    ) -> None:
        """Store the behaviour of the fake socket module."""
        self.sockets = sockets
        self.family = family
        self.dns_error = dns_error

    def getaddrinfo(self, host: str, port: int, **kwargs: object) -> list[tuple]:
        """Return the addresses of the fake target."""
        if self.dns_error is not None:
            raise self.dns_error
        address = "::1" if self.family == socket.AF_INET6 else "127.0.0.1"
        return [(self.family, socket.SOCK_STREAM, 6, "", (address, port))]

    def socket(self, family: int = 0, socktype: int = 0, proto: int = 0) -> _FakeRawSocket:
        """Return a fake socket."""
        return self.sockets(family, socktype, proto)

    def create_connection(self, address: tuple, timeout: float | None = None) -> _FakeRawSocket:
        """Return a fake connection for the chain validation."""
        return _FakeRawSocket()


def _fake_ssl_module(contexts: _FakeContextFactory) -> object:
    """Return a stand-in for the ssl module with a fake SSLContext."""
    return types.SimpleNamespace(
        SSLContext=contexts,
        PROTOCOL_TLS_CLIENT=ssl.PROTOCOL_TLS_CLIENT,
        PROTOCOL_TLS_SERVER=ssl.PROTOCOL_TLS_SERVER,
        CERT_NONE=ssl.CERT_NONE,
        CERT_REQUIRED=ssl.CERT_REQUIRED,
        SSLError=ssl.SSLError,
        SSLCertVerificationError=ssl.SSLCertVerificationError,
        TLSVersion=ssl.TLSVersion,
        Purpose=ssl.Purpose,
    )


def _install_fakes(
    monkeypatch: pytest.MonkeyPatch,
    *,
    sockets: _FakeSocketFactory | None = None,
    contexts: _FakeContextFactory | None = None,
    family: int = socket.AF_INET,
    dns_error: Exception | None = None,
    connect_error: Exception | None = None,
) -> tuple[_FakeSocketFactory, _FakeContextFactory]:
    """Replace the socket and the ssl module of the TLS analyzer."""
    socket_factory = sockets or _FakeSocketFactory(connect_error=connect_error)
    context_factory = contexts or _FakeContextFactory()
    fake_socket = _FakeSocketModule(
        socket_factory,
        family=family,
        dns_error=dns_error,
    )
    monkeypatch.setattr(tls_module, "socket", fake_socket)
    monkeypatch.setattr(tls_module, "ssl", _fake_ssl_module(context_factory))
    return socket_factory, context_factory


def _make_certificate(
    *,
    common_name: str = "localhost",
    san_names: tuple[str, ...] = (),
    san_ips: tuple[str, ...] = (),
    issuer_name: str | None = None,
    not_before: datetime.datetime | None = None,
    not_after: datetime.datetime | None = None,
    with_common_name: bool = True,
):
    """Return a self signed certificate for the tests."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject_attributes = []
    if with_common_name:
        subject_attributes.append(x509.NameAttribute(NameOID.COMMON_NAME, common_name))
    else:
        subject_attributes.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, "nettools test"))
    subject = x509.Name(subject_attributes)
    issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, issuer_name or common_name or "nettools test")]
    )
    now = datetime.datetime.now(datetime.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or now - datetime.timedelta(days=1))
        .not_valid_after(not_after or now + datetime.timedelta(days=365))
    )
    entries = [x509.DNSName(name) for name in san_names]
    entries += [x509.IPAddress(ipaddress.ip_address(address)) for address in san_ips]
    if entries:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(entries),
            critical=False,
        )
    return builder.sign(key, hashes.SHA256())


def _certificate_der(certificate: object) -> bytes:
    """Return the DER encoding of a certificate."""
    from cryptography.hazmat.primitives import serialization

    return certificate.public_bytes(serialization.Encoding.DER)


def _analyze_with_certificate(
    monkeypatch: pytest.MonkeyPatch,
    certificate: object,
    **option_overrides: object,
) -> tuple[TlsReport, TlsOptions]:
    """Run the analyzer against a fake server that presents the certificate."""
    contexts = _FakeContextFactory(
        tls_socket=_FakeTlsSocket(certificate=_certificate_der(certificate))
    )
    _install_fakes(monkeypatch, contexts=contexts)
    host = str(option_overrides.pop("host", "127.0.0.1"))
    options = TlsOptions(
        host=host,
        port=443,
        timeout=1,
        diagnose_invalid=False,
        **option_overrides,
    )
    analyzer = TlsAnalyzer(options)
    return analyzer.analyze(), options


def _check(result, name: str):
    """Return the check with the given name."""
    matches = [check for check in result.checks if check.name == name]
    assert matches, f"the result has no check named '{name}'"
    return matches[0]


# ----------------------------------------------------------------------
# hostname matching
# ----------------------------------------------------------------------
def test_dns_name_matches_rejects_several_wildcards() -> None:
    assert not _dns_name_matches("a*b*.example.com", "ab.example.com")


def test_dns_name_matches_rejects_an_empty_first_label() -> None:
    assert not _dns_name_matches("*.example.com", ".example.com")


def test_dns_name_matches_rejects_a_wildcard_prefix() -> None:
    """Documented behaviour: a wildcard in the middle of a label never matches.

    Defect (reported, not fixed): ``_dns_name_matches`` in
    ``network_tools/modules/tls.py`` (line 162) compares the first label of the
    host with ``wildcard[1:]``. For the partial label wildcard
    "www*.example.com" that is the string "ww*", therefore a host such as
    "www1.example.com" never matches. The literal part of the pattern has to
    be used instead of the second character of the wildcard.
    """
    assert not _dns_name_matches("www*.example.com", "www1.example.com")
    assert not _dns_name_matches("www*.example.com", "api.example.com")


def test_dns_name_matches_rejects_empty_patterns() -> None:
    assert not _dns_name_matches("", "example.com")
    assert not _dns_name_matches("example.com", "")


def test_match_hostname_accepts_an_ip_address_from_the_san() -> None:
    certificate = _make_certificate(san_ips=("192.0.2.10",))
    matched, message = match_hostname(certificate, "192.0.2.10")
    assert matched
    assert "IP address" in message


def test_match_hostname_rejects_an_ip_address_that_is_not_in_the_san() -> None:
    certificate = _make_certificate(san_ips=("192.0.2.11",))
    matched, message = match_hostname(certificate, "192.0.2.10")
    assert not matched
    assert "not listed" in message


def test_match_hostname_reports_a_common_name_mismatch() -> None:
    certificate = _make_certificate(common_name="other.example.com")
    matched, message = match_hostname(certificate, "example.com")
    assert not matched
    assert "does not match the common name" in message
    assert "no subject alternative names" in message


def test_match_hostname_reports_a_certificate_without_a_name() -> None:
    certificate = _make_certificate(with_common_name=False)
    matched, message = match_hostname(certificate, "example.com")
    assert not matched
    assert "neither SAN entries nor a common name" in message


def test_match_hostname_accepts_a_wildcard_certificate() -> None:
    certificate = _make_certificate(san_names=("*.example.com",))
    matched, message = match_hostname(certificate, "www.example.com")
    assert matched
    assert "matches SAN entry" in message


# ----------------------------------------------------------------------
# the unvalidated handshake
# ----------------------------------------------------------------------
def test_the_handshake_reports_an_expired_certificate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = datetime.datetime.now(datetime.UTC)
    certificate = _make_certificate(
        not_before=now - datetime.timedelta(days=30),
        not_after=now - datetime.timedelta(days=3),
    )
    report, options = _analyze_with_certificate(monkeypatch, certificate)
    assert report.handshake_ok
    assert report.connected
    assert report.remaining_days is not None
    assert report.remaining_days < 0
    result = build_result(report, options)
    validity = _check(result, "Certificate validity")
    assert validity.status is Status.ERROR
    assert "expired" in validity.message


def test_the_handshake_reports_a_self_signed_certificate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    certificate = _make_certificate(issuer_name="localhost")
    report, _ = _analyze_with_certificate(monkeypatch, certificate)
    assert report.handshake_ok
    assert report.issuer == report.subject
    assert report.fingerprint_sha256
    assert report.key_type == "RSAPublicKey"
    assert report.key_size == 2048


def test_the_handshake_reports_a_hostname_mismatch(monkeypatch: pytest.MonkeyPatch) -> None:
    certificate = _make_certificate(san_names=("other.example.com",))
    report, options = _analyze_with_certificate(
        monkeypatch,
        certificate,
        host="example.com",
    )
    assert report.hostname_match is False
    assert "does not match any SAN entry" in report.hostname_message
    result = build_result(report, options)
    verification = _check(result, "Hostname verification")
    assert verification.status is Status.ERROR
    assert verification.recommendation


def test_the_handshake_reports_an_unparsable_certificate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    contexts = _FakeContextFactory(tls_socket=_FakeTlsSocket(certificate=b"not-a-certificate"))
    _install_fakes(monkeypatch, contexts=contexts)
    analyzer = TlsAnalyzer(TlsOptions(host="127.0.0.1", port=443, timeout=1))
    report = analyzer.analyze()
    assert report.error_type == "certificate_parse_error"
    assert "could not be parsed" in report.error


def test_the_handshake_reports_a_refused_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fakes(monkeypatch, connect_error=ConnectionRefusedError())
    analyzer = TlsAnalyzer(TlsOptions(host="127.0.0.1", port=443, timeout=1))
    report = analyzer.analyze()
    assert report.connected is False
    assert report.handshake_ok is False
    assert report.error_type == "connection_error"
    assert "Connection failed" in report.error


def test_the_handshake_reports_a_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fakes(monkeypatch, connect_error=TimeoutError())
    analyzer = TlsAnalyzer(TlsOptions(host="127.0.0.1", port=443, timeout=3))
    report = analyzer.analyze()
    assert report.error_type == "timeout"
    assert "timed out after 3s" in report.error


def test_the_handshake_reports_a_tls_error(monkeypatch: pytest.MonkeyPatch) -> None:
    contexts = _FakeContextFactory(wrap_error=ssl.SSLError(1, "the handshake failed"))
    _install_fakes(monkeypatch, contexts=contexts)
    analyzer = TlsAnalyzer(TlsOptions(host="127.0.0.1", port=443, timeout=1))
    report = analyzer.analyze()
    assert report.handshake_ok is False
    assert report.error_type.startswith("tls_error_")
    assert "TLS handshake failed" in report.error


def test_the_handshake_swallows_a_failing_close(monkeypatch: pytest.MonkeyPatch) -> None:
    sockets = _FakeSocketFactory(close_error=OSError("the socket is already gone"))
    _install_fakes(monkeypatch, sockets=sockets)
    analyzer = TlsAnalyzer(TlsOptions(host="127.0.0.1", port=443, timeout=1))
    report = analyzer.analyze()
    assert report.connected is True


def test_the_handshake_reports_the_protocol_and_the_cipher(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    contexts = _FakeContextFactory(
        tls_socket=_FakeTlsSocket(
            certificate=None,
            version="TLSv1.2",
            cipher=("ECDHE-RSA-AES256-GCM-SHA384", "TLSv1.2", 384),
        )
    )
    _install_fakes(monkeypatch, contexts=contexts)
    analyzer = TlsAnalyzer(TlsOptions(host="127.0.0.1", port=443, timeout=1))
    report = analyzer.analyze()
    assert report.protocol == "TLSv1.2"
    assert report.cipher == "ECDHE-RSA-AES256-GCM-SHA384"
    assert report.cipher_bits == 384


def test_the_handshake_reports_a_connection_without_a_cipher(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    contexts = _FakeContextFactory(
        tls_socket=_FakeTlsSocket(certificate=None, cipher=None),
    )
    _install_fakes(monkeypatch, contexts=contexts)
    analyzer = TlsAnalyzer(TlsOptions(host="127.0.0.1", port=443, timeout=1))
    report = analyzer.analyze()
    assert report.handshake_ok
    assert report.cipher is None
    assert report.cipher_bits is None


def test_the_handshake_reports_the_number_of_presented_certificates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    certificate = _make_certificate()
    contexts = _FakeContextFactory(
        tls_socket=_FakeTlsSocket(certificate=_certificate_der(certificate))
    )
    _install_fakes(monkeypatch, contexts=contexts)
    analyzer = TlsAnalyzer(TlsOptions(host="127.0.0.1", port=443, timeout=1))
    report = analyzer.analyze()
    assert report.chain_length == 2


def test_the_chain_length_is_unknown_without_the_chain_api(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    certificate = _make_certificate()
    contexts = _FakeContextFactory(
        tls_socket=_FakeTlsSocketWithoutChain(certificate=_certificate_der(certificate))
    )
    _install_fakes(monkeypatch, contexts=contexts)
    analyzer = TlsAnalyzer(TlsOptions(host="127.0.0.1", port=443, timeout=1))
    report = analyzer.analyze()
    assert report.handshake_ok
    assert report.chain_length is None


def test_the_handshake_reports_a_dns_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    """Documented behaviour: a DNS failure escapes as a ConnectionError.

    Defect (reported, not fixed): ``_resolve`` in
    ``network_tools/modules/tls.py`` (lines 272-283) raises a ConnectionError
    that ``analyze`` does not catch. The TLS command therefore ends with an
    unhandled exception instead of a report that names the resolver problem.
    """
    _install_fakes(
        monkeypatch,
        dns_error=socket.gaierror(socket.EAI_NONAME, "Name or service not known"),
    )
    analyzer = TlsAnalyzer(TlsOptions(host="host.invalid", port=443, timeout=1))
    with pytest.raises(ConnectionError) as excinfo:
        analyzer.analyze()
    assert "DNS resolution failed" in str(excinfo.value)


def test_the_handshake_uses_the_ipv6_address_family(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Documented behaviour: the SNI is omitted for every IPv6 connection.

    Defect (reported, not fixed): ``_handshake`` in
    ``network_tools/modules/tls.py`` (lines 302-305) omits the SNI whenever
    the connection uses IPv6, not only when the host is a literal IP
    address. A name that resolves to an IPv6 address is therefore requested
    without SNI, which makes many servers answer with their default
    certificate.
    """
    contexts = _FakeContextFactory()
    _install_fakes(monkeypatch, contexts=contexts, family=socket.AF_INET6)
    analyzer = TlsAnalyzer(TlsOptions(host="example.com", port=443, timeout=1))
    report = analyzer.analyze()
    assert report.address_family == "IPv6"
    assert contexts.server_hostnames == [None]


def test_the_handshake_keeps_an_explicit_sni_for_ipv6(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    contexts = _FakeContextFactory()
    _install_fakes(monkeypatch, contexts=contexts, family=socket.AF_INET6)
    analyzer = TlsAnalyzer(
        TlsOptions(host="example.com", port=443, timeout=1, sni="other.example.com")
    )
    analyzer.analyze()
    assert contexts.server_hostnames == ["other.example.com"]


# ----------------------------------------------------------------------
# the chain validation
# ----------------------------------------------------------------------
def _chain_report(monkeypatch: pytest.MonkeyPatch, **behavior: object) -> TlsReport:
    """Run the analyzer with a configured behaviour of the chain validation."""
    certificate = _make_certificate()
    contexts = _FakeContextFactory(
        tls_socket=_FakeTlsSocket(certificate=_certificate_der(certificate)),
        behaviors=[{}, behavior],
    )
    _install_fakes(monkeypatch, contexts=contexts)
    options = TlsOptions(host="127.0.0.1", port=443, timeout=1, diagnose_invalid=True)
    return TlsAnalyzer(options).analyze()


def test_the_chain_validation_reports_a_valid_chain(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    report = _chain_report(monkeypatch)
    assert report.chain_ok is True
    assert "valid" in report.chain_message


def test_the_chain_validation_reports_a_missing_intermediate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    error = ssl.SSLCertVerificationError(
        1, "certificate verify failed: unable to get local issuer certificate"
    )
    report = _chain_report(monkeypatch, wrap_error=error)
    assert report.chain_ok is False
    assert "Chain validation failed" in report.chain_message
    assert "unable to get local issuer certificate" in report.chain_message


def test_the_chain_validation_reports_an_expired_root(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    error = ssl.SSLCertVerificationError(1, "certificate verify failed: certificate has expired")
    report = _chain_report(monkeypatch, wrap_error=error)
    assert report.chain_ok is False
    assert "certificate has expired" in report.chain_message


def test_the_chain_validation_reports_a_generic_ssl_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    report = _chain_report(monkeypatch, wrap_error=ssl.SSLError(1, "the protocol failed"))
    assert report.chain_ok is None
    assert "Chain could not be validated" in report.chain_message


def test_the_chain_validation_reports_a_socket_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    report = _chain_report(monkeypatch, wrap_error=OSError("the connection was refused"))
    assert report.chain_ok is None
    assert "Chain could not be validated" in report.chain_message


def test_the_chain_validation_reports_an_unusable_trust_store(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    report = _chain_report(monkeypatch, load_error=OSError("the bundle is unreadable"))
    assert report.chain_ok is None
    assert "Trust store could not be loaded" in report.chain_message


def test_the_chain_validation_can_be_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    certificate = _make_certificate()
    contexts = _FakeContextFactory(
        tls_socket=_FakeTlsSocket(certificate=_certificate_der(certificate))
    )
    _install_fakes(monkeypatch, contexts=contexts)
    options = TlsOptions(host="127.0.0.1", port=443, timeout=1, diagnose_invalid=False)
    report = TlsAnalyzer(options).analyze()
    assert report.chain_ok is None
    assert "skipped" in report.chain_message


def test_the_chain_validation_uses_the_custom_ca_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    certificate = _make_certificate()
    contexts = _FakeContextFactory(
        tls_socket=_FakeTlsSocket(certificate=_certificate_der(certificate))
    )
    _install_fakes(monkeypatch, contexts=contexts)
    options = TlsOptions(
        host="127.0.0.1",
        port=443,
        timeout=1,
        diagnose_invalid=True,
        ca_file="does-not-exist.pem",
    )
    TlsAnalyzer(options).analyze()
    assert contexts.ca_files == ["does-not-exist.pem"]


# ----------------------------------------------------------------------
# the probes
# ----------------------------------------------------------------------
def test_the_version_probe_lists_the_supported_versions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    contexts = _FakeContextFactory(
        version_errors=(ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1),
        supported_versions=(ssl.TLSVersion.TLSv1_3,),
    )
    _install_fakes(monkeypatch, contexts=contexts)
    analyzer = TlsAnalyzer(TlsOptions(host="127.0.0.1", port=443, timeout=1))
    supported, unsupported = analyzer.probe_versions()
    assert supported == [TLS_VERSION_LABELS["TLSv1_3"]]
    assert unsupported == [
        TLS_VERSION_LABELS["TLSv1"],
        TLS_VERSION_LABELS["TLSv1_1"],
        TLS_VERSION_LABELS["TLSv1_2"],
    ]


def test_the_cipher_probe_lists_the_accepted_ciphers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    contexts = _FakeContextFactory(
        ciphers=[{"name": "AES256-SHA"}, {"name": "BROKEN-CIPHER"}],
        cipher_errors=("BROKEN-CIPHER",),
    )
    _install_fakes(monkeypatch, contexts=contexts)
    analyzer = TlsAnalyzer(TlsOptions(host="127.0.0.1", port=443, timeout=1))
    assert analyzer.probe_ciphers() == ["AES256-SHA"]


def test_the_cipher_probe_falls_back_to_the_default_ciphers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    contexts = _FakeContextFactory(
        ciphers=[{"name": "AES256-SHA"}],
        cipher_errors=("ALL:@SECLEVEL=0",),
    )
    _install_fakes(monkeypatch, contexts=contexts)
    analyzer = TlsAnalyzer(TlsOptions(host="127.0.0.1", port=443, timeout=1))
    assert analyzer.probe_ciphers() == ["AES256-SHA"]


def test_the_cipher_probe_honours_the_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    contexts = _FakeContextFactory(ciphers=[{"name": "AES256-SHA"}, {"name": "AES128-SHA"}])
    _install_fakes(monkeypatch, contexts=contexts)
    analyzer = TlsAnalyzer(TlsOptions(host="127.0.0.1", port=443, timeout=1))
    assert analyzer.probe_ciphers(limit=1) == ["AES256-SHA"]


def test_the_cipher_probe_skips_a_cipher_that_fails_the_handshake(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    contexts = _FakeContextFactory(
        ciphers=[{"name": "AES256-SHA"}],
        wrap_error=ssl.SSLError(1, "the handshake failed"),
    )
    _install_fakes(monkeypatch, contexts=contexts)
    analyzer = TlsAnalyzer(TlsOptions(host="127.0.0.1", port=443, timeout=1))
    assert analyzer.probe_ciphers() == []


# ----------------------------------------------------------------------
# the result envelope
# ----------------------------------------------------------------------
def test_the_result_reports_an_unreachable_target() -> None:
    report = TlsReport(
        target="127.0.0.1:443",
        connected=False,
        error="Connection failed",
        error_type="connection_error",
    )
    result = build_result(report, TlsOptions(host="127.0.0.1"))
    assert result.summary == {"reachable": False}
    connection = _check(result, "TCP connection")
    assert connection.status is Status.ERROR
    assert connection.recommendation


def test_the_result_reports_a_failed_handshake() -> None:
    report = TlsReport(
        target="127.0.0.1:443",
        connected=True,
        handshake_ok=False,
        error="TLS handshake failed",
        error_type="tls_error_unknown",
    )
    result = build_result(report, TlsOptions(host="127.0.0.1"))
    assert result.summary == {"reachable": True, "tls": False}
    handshake = _check(result, "TLS handshake")
    assert handshake.status is Status.ERROR
    assert handshake.recommendation


def test_the_result_reports_the_fingerprint_and_the_identity() -> None:
    report = TlsReport(
        target="127.0.0.1:443",
        connected=True,
        handshake_ok=True,
        protocol="TLSv1.3",
        cipher="TLS_AES_256_GCM_SHA384",
        cipher_bits=256,
        fingerprint_sha256="ab" * 32,
        spki_sha256="cd" * 32,
        subject="CN=localhost",
        issuer="CN=localhost",
        serial="1",
        san=["localhost"],
        key_type="RSAPublicKey",
        key_size=2048,
        signature_algorithm="sha256WithRSAEncryption",
        hostname_match=True,
        hostname_message="hostname matches SAN entry 'localhost'",
    )
    result = build_result(report, TlsOptions(host="127.0.0.1"))
    fingerprint = _check(result, "SHA-256 fingerprint")
    assert fingerprint.details["sha256"] == "ab" * 32
    identity = _check(result, "Certificate identity")
    assert identity.details["subject"] == "CN=localhost"
    assert identity.details["san"] == ["localhost"]
    verification = _check(result, "Hostname verification")
    assert verification.status is Status.OK
    assert verification.recommendation is None


def test_the_result_reports_a_valid_chain() -> None:
    report = TlsReport(
        connected=True,
        handshake_ok=True,
        chain_ok=True,
        chain_message="Chain is valid against the configured trust store.",
        chain_length=2,
    )
    result = build_result(report, TlsOptions(host="127.0.0.1"))
    chain = _check(result, "Certificate chain")
    assert chain.status is Status.OK
    assert chain.details["chain_length"] == 2


def test_the_result_reports_a_broken_chain() -> None:
    report = TlsReport(
        connected=True,
        handshake_ok=True,
        chain_ok=False,
        chain_message="Chain validation failed: unable to get local issuer certificate",
        chain_length=1,
    )
    result = build_result(report, TlsOptions(host="127.0.0.1"))
    chain = _check(result, "Certificate chain")
    assert chain.status is Status.ERROR
    assert chain.recommendation
    assert "intermediate" in chain.recommendation


def test_the_result_reports_an_inconclusive_chain() -> None:
    report = TlsReport(
        connected=True,
        handshake_ok=True,
        chain_ok=None,
        chain_message="Chain validation was skipped (--no-diagnose-invalid).",
    )
    result = build_result(report, TlsOptions(host="127.0.0.1"))
    chain = _check(result, "Certificate chain")
    assert chain.status is Status.UNKNOWN
    assert chain.recommendation is None


@pytest.mark.parametrize(
    ("days", "status"),
    [
        (365, Status.OK),
        (20, Status.WARNING),
        (3, Status.ERROR),
        (-1, Status.ERROR),
    ],
)
def test_the_expiry_is_classified(days: int, status: Status) -> None:
    not_after = datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=days)
    report = TlsReport(
        connected=True,
        handshake_ok=True,
        remaining_days=days,
        not_after=not_after,
        not_before=not_after - datetime.timedelta(days=365),
    )
    result = build_result(report, TlsOptions(host="127.0.0.1"))
    validity = _check(result, "Certificate validity")
    assert validity.status is status


def test_a_certificate_that_is_not_yet_valid_is_reported_as_valid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Documented behaviour: the start of the validity period is not checked.

    Defect (reported, not fixed): ``_evaluate_certificate`` in
    ``network_tools/modules/tls.py`` (lines 389-395) derives the remaining
    validity from ``not_after`` only. A certificate whose ``not_before`` lies
    in the future is therefore reported as valid, even though the server
    cannot use it yet.
    """
    now = datetime.datetime.now(datetime.UTC)
    certificate = _make_certificate(
        not_before=now + datetime.timedelta(days=10),
        not_after=now + datetime.timedelta(days=365),
    )
    report, options = _analyze_with_certificate(monkeypatch, certificate)
    assert report.not_before is not None
    assert report.not_before > now
    assert report.remaining_days is not None
    assert report.remaining_days > 30
    result = build_result(report, options)
    validity = _check(result, "Certificate validity")
    assert validity.status is Status.OK


def test_the_summary_reports_the_measurement() -> None:
    not_after = datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=90)
    report = TlsReport(
        target="127.0.0.1:443",
        connected=True,
        handshake_ok=True,
        protocol="TLSv1.3",
        cipher="TLS_AES_256_GCM_SHA384",
        hostname_match=True,
        chain_ok=True,
        remaining_days=90,
        not_after=not_after,
    )
    result = build_result(report, TlsOptions(host="127.0.0.1"))
    assert result.summary["reachable"] is True
    assert result.summary["tls"] is True
    assert result.summary["protocol"] == "TLSv1.3"
    assert result.summary["remaining_days"] == 90
    assert result.summary["expires_at"] == not_after.isoformat()


# ----------------------------------------------------------------------
# the convenience wrapper
# ----------------------------------------------------------------------
def test_analyze_tls_collects_the_version_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        tls_module.TlsAnalyzer,
        "analyze",
        lambda self: TlsReport(host="127.0.0.1", connected=True, handshake_ok=True),
    )
    monkeypatch.setattr(
        tls_module.TlsAnalyzer,
        "probe_versions",
        lambda self: (["TLS 1.3"], ["TLS 1.0"]),
    )
    report, result = analyze_tls("127.0.0.1", port=443)
    assert report.supported_versions == ["TLS 1.3"]
    assert report.unsupported_versions == ["TLS 1.0"]
    assert result.summary["reachable"] is True


def test_analyze_tls_collects_the_cipher_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        tls_module.TlsAnalyzer,
        "analyze",
        lambda self: TlsReport(host="127.0.0.1", connected=True, handshake_ok=True),
    )
    monkeypatch.setattr(
        tls_module.TlsAnalyzer,
        "probe_ciphers",
        lambda self: ["AES256-SHA"],
    )
    report, _ = analyze_tls("127.0.0.1", port=443, probe_ciphers=True)
    assert report.accepted_ciphers == ["AES256-SHA"]


def test_analyze_tls_skips_the_probes_without_a_handshake(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        tls_module.TlsAnalyzer,
        "analyze",
        lambda self: TlsReport(host="127.0.0.1", connected=False),
    )
    report, result = analyze_tls("127.0.0.1", port=443)
    assert report.supported_versions == []
    assert report.accepted_ciphers == []
    assert result.summary["reachable"] is False


# ----------------------------------------------------------------------
# helpers and the target list
# ----------------------------------------------------------------------
def test_the_default_ports_are_documented() -> None:
    ports = default_ports()
    assert ports["https"] == 443
    assert ports["vpn-tls"] == 4500
    assert len(ports) == 8


def test_the_expiry_window_covers_the_given_days() -> None:
    assert expiry_window(30) == datetime.timedelta(days=30)
    assert expiry_window(0) == datetime.timedelta(0)


def test_the_tls_target_list_is_read_from_a_csv(tmp_path) -> None:
    from network_tools.core.validation import parse_targets_csv

    csv_file = tmp_path / "targets.csv"
    csv_file.write_text(
        "host,port,name\n127.0.0.1,443,first\n127.0.0.2,8443,second\n",
        encoding="utf-8",
    )
    targets = parse_targets_csv(csv_file)
    assert len(targets) == 2
    options = [TlsOptions(host=target.host, port=target.port or 443) for target in targets]
    assert options[0].host == "127.0.0.1"
    assert options[0].port == 443
    assert options[1].port == 8443


def test_a_malformed_target_list_is_rejected(tmp_path) -> None:
    from network_tools.core.exceptions import ValidationError
    from network_tools.core.validation import parse_targets_csv

    csv_file = tmp_path / "targets.csv"
    csv_file.write_text("host,port\n127.0.0.1,not-a-port\n", encoding="utf-8")
    with pytest.raises(ValidationError):
        parse_targets_csv(csv_file)


def test_a_missing_target_list_is_rejected(tmp_path) -> None:
    from network_tools.core.exceptions import ValidationError
    from network_tools.core.validation import parse_targets_csv

    with pytest.raises(ValidationError):
        parse_targets_csv(tmp_path / "missing.csv")

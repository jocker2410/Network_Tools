#   File:       tls.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""TLS / SSL certificate analyzer.

The analyzer connects to a target, retrieves the presented leaf certificate
*without* failing on an invalid certificate, and then evaluates it: validity
period, subject, issuer, subject alternative names, hostname match, chain
completeness, negotiated TLS version and cipher, and fingerprints.

An expired or otherwise broken certificate is exactly the case an administrator
needs to see, therefore the certificate is always retrieved unvalidated and the
validation result is reported separately.
"""

from __future__ import annotations

import hashlib
import ipaddress
import socket
import ssl
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from typing import Any

from network_tools.core.logging import get_logger
from network_tools.core.models import CheckResult, Confidence, Severity, Status, ToolResult
from network_tools.core.utils import ensure_utc, humanize_ttl, utc_now
from network_tools.core.validation import validate_host, validate_port, validate_timeout

try:  # pragma: no cover - import guard
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import ExtensionOID, NameOID

    CRYPTO_AVAILABLE = True
except ImportError:  # pragma: no cover - fallback path
    x509 = None  # type: ignore[assignment]
    hashes = None  # type: ignore[assignment]
    serialization = None  # type: ignore[assignment]
    ExtensionOID = None  # type: ignore[assignment,misc]
    NameOID = None  # type: ignore[assignment,misc]
    CRYPTO_AVAILABLE = False

__all__ = [
    "TLS_VERSION_LABELS",
    "TlsAnalyzer",
    "TlsReport",
    "match_hostname",
]

LOGGER = get_logger(__name__)

TLS_VERSION_LABELS: dict[str, str] = {
    "TLSv1": "TLS 1.0",
    "TLSv1_1": "TLS 1.1",
    "TLSv1_2": "TLS 1.2",
    "TLSv1_3": "TLS 1.3",
    "SSLv3": "SSL 3.0",
}


@dataclass(slots=True)
class TlsOptions:
    """Configuration of a single TLS analysis run."""

    host: str
    port: int = 443
    timeout: float = 10.0
    sni: str | None = None
    ca_file: str | None = None
    probe_versions: bool = True
    probe_ciphers: bool = False
    check_sni: bool = False
    diagnose_invalid: bool = True
    warn_days: int = 30
    critical_days: int = 7


@dataclass(slots=True)
class TlsReport:
    """Structured result of one TLS analysis."""

    target: str = ""
    host: str = ""
    port: int = 443
    connected: bool = False
    handshake_ok: bool = False
    protocol: str | None = None
    cipher: str | None = None
    cipher_bits: int | None = None
    subject: str | None = None
    issuer: str | None = None
    serial: str | None = None
    not_before: datetime | None = None
    not_after: datetime | None = None
    remaining_days: float | None = None
    san: list[str] = field(default_factory=list)
    fingerprint_sha256: str | None = None
    spki_sha256: str | None = None
    key_type: str | None = None
    key_size: int | None = None
    signature_algorithm: str | None = None
    hostname_match: bool | None = None
    hostname_message: str = ""
    chain_ok: bool | None = None
    chain_message: str = ""
    chain_length: int | None = None
    supported_versions: list[str] = field(default_factory=list)
    unsupported_versions: list[str] = field(default_factory=list)
    accepted_ciphers: list[str] = field(default_factory=list)
    error: str | None = None
    error_type: str | None = None
    retrieved_unvalidated: bool = True
    local_address: str | None = None
    resolved_address: str | None = None
    address_family: str | None = None
    duration_ms: float | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON serialisable representation."""
        payload = asdict(self)
        for key in ("not_before", "not_after"):
            value = payload.get(key)
            if isinstance(value, datetime):
                payload[key] = ensure_utc(value).isoformat()
        return payload


# ----------------------------------------------------------------------
# hostname matching (RFC 6125 style, independent of the ssl module)
# ----------------------------------------------------------------------
def _dns_name_matches(pattern: str, hostname: str) -> bool:
    """Return ``True`` if ``hostname`` matches the certificate name ``pattern``."""
    pattern = pattern.strip().lower().rstrip(".")
    hostname = hostname.strip().lower().rstrip(".")
    if not pattern or not hostname:
        return False
    if pattern == hostname:
        return True
    if "*" not in pattern:
        return False
    pattern_labels = pattern.split(".")
    host_labels = hostname.split(".")
    if pattern_labels[0].count("*") != 1:
        return False
    if len(pattern_labels) != len(host_labels):
        return False
    if len(pattern_labels) < 3:
        # A wildcard must not cover a public suffix such as "*.com".
        return False
    if not host_labels[0]:
        return False
    for pattern_label, host_label in zip(pattern_labels[1:], host_labels[1:], strict=True):
        if pattern_label != host_label:
            return False
    wildcard = pattern_labels[0]
    if wildcard == "*":
        return True
    return host_labels[0].endswith(wildcard[1:]) and len(host_labels[0]) >= len(wildcard)


def match_hostname(certificate: Any, hostname: str) -> tuple[bool, str]:
    """Check ``hostname`` against the SAN entries of ``certificate``.

    Returns a tuple of the match result and a human readable explanation. Only
    subject alternative names are considered when they are present, which is
    the behaviour required by RFC 6125 and by modern browsers.
    """
    if not CRYPTO_AVAILABLE:  # pragma: no cover - cryptography is a hard dependency
        return False, "cryptography is not installed, hostname cannot be verified"

    san_entries: list[str] = []
    try:
        extension = certificate.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        )
        san_entries = [str(name) for name in extension.value.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound:
        san_entries = []
    except Exception:  # pragma: no cover - malformed certificate
        san_entries = []

    host_is_ip = False
    try:
        ipaddress.ip_address(hostname)
        host_is_ip = True
    except ValueError:
        host_is_ip = False

    if host_is_ip:
        try:
            ip_extension = certificate.extensions.get_extension_for_oid(
                ExtensionOID.SUBJECT_ALTERNATIVE_NAME
            )
            for ip in ip_extension.value.get_values_for_type(x509.IPAddress):
                if str(ip) == hostname:
                    return True, f"IP address {hostname} is listed in the certificate SAN"
        except Exception:
            pass
        return False, f"'{hostname}' is an IP address and is not listed in the certificate SAN"

    if san_entries:
        for pattern in san_entries:
            if _dns_name_matches(pattern, hostname):
                return True, f"hostname matches SAN entry '{pattern}'"
        return False, (
            f"hostname '{hostname}' does not match any SAN entry ({', '.join(san_entries)})"
        )

    common_names = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if common_names:
        common_name = str(common_names[0].value)
        if _dns_name_matches(common_name, hostname):
            return True, f"hostname matches the common name '{common_name}'"
        return False, (
            f"hostname '{hostname}' does not match the common name '{common_name}' "
            "(no subject alternative names present)"
        )
    return False, "certificate contains neither SAN entries nor a common name"


def _format_name(name: Any) -> str:
    """Render an X.509 name as ``CN=..., O=...``."""
    parts = []
    for attribute in name:
        oid = attribute.oid._name
        parts.append(f"{oid}={attribute.value}")
    return ", ".join(parts)


class TlsAnalyzer:
    """Analyse the TLS configuration of a target system."""

    def __init__(self, options: TlsOptions) -> None:
        """Create an analyzer for the given options."""
        self.options = options

    # ------------------------------------------------------------------
    def analyze(self) -> TlsReport:
        """Run the full analysis and return the structured report."""
        report = TlsReport(
            target=f"{self.options.host}:{self.options.port}",
            host=self.options.host,
            port=self.options.port,
        )
        started = utc_now()
        raw_cert, chain = self._handshake(report)
        report.duration_ms = (utc_now() - started).total_seconds() * 1000

        if raw_cert is None:
            return report

        if CRYPTO_AVAILABLE:
            try:
                certificate = x509.load_der_x509_certificate(raw_cert)
            except Exception as exc:  # pragma: no cover - defensive
                report.error = f"Certificate could not be parsed: {exc}"
                report.error_type = "certificate_parse_error"
                return report
            self._evaluate_certificate(certificate, report)
        else:  # pragma: no cover - cryptography is a hard dependency
            report.error = "cryptography is not installed, no certificate details available"
            report.error_type = "missing_dependency"

        report.chain_length = chain
        return report

    # ------------------------------------------------------------------
    def _resolve(self) -> list[Any]:
        """Resolve the target into a list of candidate socket addresses."""
        try:
            return list(
                socket.getaddrinfo(
                    self.options.host,
                    self.options.port,
                    type=socket.SOCK_STREAM,
                )
            )
        except socket.gaierror as exc:
            raise ConnectionError(f"DNS resolution failed: {exc}") from exc

    def _handshake(self, report: TlsReport) -> tuple[bytes | None, int | None]:
        """Open a TCP connection and perform an unvalidated TLS handshake."""
        candidates = self._resolve()
        last_error: Exception | None = None
        for family, socktype, proto, _canonname, sockaddr in candidates:
            raw_socket = socket.socket(family, socktype, proto)
            raw_socket.settimeout(self.options.timeout)
            try:
                raw_socket.connect(sockaddr)
                report.connected = True
                report.local_address = raw_socket.getsockname()[0]
                report.resolved_address = sockaddr[0]
                report.address_family = "IPv6" if family == socket.AF_INET6 else "IPv4"

                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                server_hostname = self.options.sni or self.options.host
                if family == socket.AF_INET6 and server_hostname == self.options.host:
                    # SNI must not carry a literal IP address.
                    server_hostname = None  # type: ignore[assignment]
                tls_socket = context.wrap_socket(raw_socket, server_hostname=server_hostname)
                with tls_socket:
                    report.handshake_ok = True
                    report.protocol = tls_socket.version()
                    cipher_info = tls_socket.cipher()
                    if cipher_info:
                        report.cipher = cipher_info[0]
                        report.cipher_bits = cipher_info[2]
                    raw_cert = tls_socket.getpeercert(binary_form=True)
                    chain = self._chain_length(tls_socket)
                    return raw_cert, chain
            except ssl.SSLError as exc:
                last_error = exc
                report.error_type = f"tls_error_{getattr(exc, 'reason', 'unknown')}"
                report.error = f"TLS handshake failed: {exc}"
                report.connected = False
            except TimeoutError as exc:
                last_error = exc
                report.error_type = "timeout"
                report.error = f"Connection timed out after {self.options.timeout:g}s"
            except OSError as exc:
                last_error = exc
                report.error_type = "connection_error"
                report.error = f"Connection failed: {exc}"
            finally:
                try:
                    raw_socket.close()
                except OSError:
                    pass
        if last_error is not None and report.error is None:  # pragma: no cover - defensive
            report.error = str(last_error)
            report.error_type = "connection_error"
        return None, None

    @staticmethod
    def _chain_length(tls_socket: ssl.SSLSocket) -> int | None:
        """Return the number of certificates the server presented."""
        getter = getattr(tls_socket, "get_unverified_chain", None)
        if getter is None:
            return None
        try:
            chain = getter()
        except Exception:  # pragma: no cover - defensive
            return None
        return len(chain) if chain else None

    # ------------------------------------------------------------------
    def _evaluate_certificate(self, certificate: Any, report: TlsReport) -> None:
        """Fill the report with the certificate details and the findings."""
        report.subject = _format_name(certificate.subject)
        report.issuer = _format_name(certificate.issuer)
        report.serial = f"{certificate.serial_number:x}"
        report.not_before = ensure_utc(certificate.not_valid_before_utc)
        report.not_after = ensure_utc(certificate.not_valid_after_utc)
        report.signature_algorithm = getattr(
            certificate.signature_algorithm_oid, "_name", str(certificate.signature_algorithm_oid)
        )

        try:
            san_extension = certificate.extensions.get_extension_for_oid(
                ExtensionOID.SUBJECT_ALTERNATIVE_NAME
            )
            names = [str(name) for name in san_extension.value.get_values_for_type(x509.DNSName)]
            names += [str(ip) for ip in san_extension.value.get_values_for_type(x509.IPAddress)]
            report.san = names
        except Exception:
            report.san = []

        try:
            public_key = certificate.public_key()
            report.key_type = type(public_key).__name__
            key_size = getattr(public_key, "key_size", None)
            report.key_size = int(key_size) if key_size else None
            spki = public_key.public_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            report.spki_sha256 = hashlib.sha256(spki).hexdigest()
        except Exception:  # pragma: no cover - defensive
            report.key_type = report.key_type or "unknown"

        report.fingerprint_sha256 = certificate.fingerprint(hashes.SHA256()).hex()

        now = utc_now()
        remaining = (report.not_after - now).total_seconds()
        report.remaining_days = remaining / 86400

        matched, message = match_hostname(certificate, self.options.sni or self.options.host)
        report.hostname_match = matched
        report.hostname_message = message

        self._verify_chain(report)

    def _verify_chain(self, report: TlsReport) -> None:
        """Validate the certificate chain with a verifying handshake."""
        if not self.options.diagnose_invalid:
            report.chain_message = "Chain validation was skipped (--no-diagnose-invalid)."
            return
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        try:
            if self.options.ca_file:
                context.load_verify_locations(cafile=self.options.ca_file)
            else:
                context.load_default_certs(ssl.Purpose.SERVER_AUTH)
        except (OSError, ssl.SSLError) as exc:
            report.chain_message = f"Trust store could not be loaded: {exc}"
            report.chain_ok = None
            return

        server_hostname = self.options.sni or self.options.host
        try:
            with (
                socket.create_connection(
                    (self.options.host, self.options.port),
                    timeout=self.options.timeout,
                ) as raw_socket,
                context.wrap_socket(raw_socket, server_hostname=server_hostname) as tls_socket,
            ):
                tls_socket.getpeercert()
        except ssl.SSLCertVerificationError as exc:
            report.chain_ok = False
            reason = getattr(exc, "verify_message", None) or str(exc)
            report.chain_message = f"Chain validation failed: {reason}"
            LOGGER.debug("chain validation failed: %s", reason)
            return
        except ssl.SSLError as exc:
            report.chain_ok = None
            report.chain_message = f"Chain could not be validated: {exc}"
            return
        except OSError as exc:
            report.chain_ok = None
            report.chain_message = f"Chain could not be validated: {exc}"
            return
        report.chain_ok = True
        report.chain_message = "Chain is valid against the configured trust store."

    # ------------------------------------------------------------------
    def probe_versions(self) -> tuple[list[str], list[str]]:
        """Determine which TLS versions the target accepts."""
        supported: list[str] = []
        unsupported: list[str] = []
        candidates = [
            ("TLSv1", ssl.TLSVersion.TLSv1),
            ("TLSv1_1", ssl.TLSVersion.TLSv1_1),
            ("TLSv1_2", ssl.TLSVersion.TLSv1_2),
            ("TLSv1_3", ssl.TLSVersion.TLSv1_3),
        ]
        for label, version in candidates:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            try:
                context.minimum_version = version
                context.maximum_version = version
            except (ValueError, OSError):
                unsupported.append(TLS_VERSION_LABELS.get(label, label))
                continue
            try:
                with (
                    socket.create_connection(
                        (self.options.host, self.options.port), timeout=self.options.timeout
                    ) as raw_socket,
                    context.wrap_socket(
                        raw_socket, server_hostname=self.options.sni or self.options.host
                    ),
                ):
                    pass
                supported.append(TLS_VERSION_LABELS.get(label, label))
            except (ssl.SSLError, OSError):
                unsupported.append(TLS_VERSION_LABELS.get(label, label))
        return supported, unsupported

    def probe_ciphers(self, limit: int = 40) -> list[str]:
        """Determine which cipher suites the target accepts."""
        accepted: list[str] = []
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            context.set_ciphers("ALL:@SECLEVEL=0")
        except ssl.SSLError:
            context.set_ciphers("DEFAULT")
        for cipher in context.get_ciphers():
            if len(accepted) >= limit:
                break
            probe = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            probe.check_hostname = False
            probe.verify_mode = ssl.CERT_NONE
            try:
                probe.set_ciphers(cipher["name"])
            except ssl.SSLError:
                continue
            try:
                with (
                    socket.create_connection(
                        (self.options.host, self.options.port), timeout=self.options.timeout
                    ) as raw_socket,
                    probe.wrap_socket(
                        raw_socket, server_hostname=self.options.sni or self.options.host
                    ),
                ):
                    pass
                accepted.append(cipher["name"])
            except (ssl.SSLError, OSError):
                continue
        return accepted


def build_result(report: TlsReport, options: TlsOptions) -> ToolResult:
    """Convert a :class:`TlsReport` into the common result envelope."""
    result = ToolResult(tool="tls", target=report.target)
    result.data = report.to_dict()

    if not report.connected:
        result.add(
            CheckResult(
                name="TCP connection",
                status=Status.ERROR,
                severity=Severity.ERROR,
                message=report.error or "The target could not be reached.",
                details={"error_type": report.error_type},
                recommendation=(
                    "Check the routing, the firewall policy and the listening port "
                    "before analysing the certificate."
                ),
            )
        )
        result.summary = {"reachable": False}
        return result

    result.add(
        CheckResult(
            name="TCP connection",
            status=Status.OK,
            severity=Severity.OK,
            message=f"Connection to {report.target} established.",
            details={
                "local_address": report.local_address,
                "resolved_address": report.resolved_address,
                "address_family": report.address_family,
            },
        )
    )

    if not report.handshake_ok:
        result.add(
            CheckResult(
                name="TLS handshake",
                status=Status.ERROR,
                severity=Severity.ERROR,
                message=report.error or "The TLS handshake failed.",
                details={"error_type": report.error_type},
                recommendation=(
                    "Confirm that the service speaks TLS on this port and that no "
                    "intermediate TLS inspection device breaks the negotiation."
                ),
            )
        )
        result.summary = {"reachable": True, "tls": False}
        return result

    result.add(
        CheckResult(
            name="TLS handshake",
            status=Status.OK,
            severity=Severity.OK,
            message=f"Handshake successful ({report.protocol}, {report.cipher}).",
            details={
                "protocol": report.protocol,
                "cipher": report.cipher,
                "cipher_bits": report.cipher_bits,
            },
        )
    )

    if report.fingerprint_sha256:
        result.add(
            CheckResult(
                name="SHA-256 fingerprint",
                status=Status.OK,
                severity=Severity.INFO,
                message="Certificate fingerprint computed (see the fingerprint field above).",
                details={
                    "sha256": report.fingerprint_sha256,
                    "spki_sha256": report.spki_sha256,
                },
            )
        )

    if report.hostname_match is not None:
        ok = report.hostname_match
        result.add(
            CheckResult(
                name="Hostname verification",
                status=Status.OK if ok else Status.ERROR,
                severity=Severity.OK if ok else Severity.ERROR,
                message=report.hostname_message,
                confidence=Confidence.CONFIRMED,
                recommendation=(
                    None
                    if ok
                    else "Issue a certificate that contains the requested hostname in the SAN."
                ),
            )
        )

    if report.chain_ok is True:
        result.add(
            CheckResult(
                name="Certificate chain",
                status=Status.OK,
                severity=Severity.OK,
                message=report.chain_message,
                details={"chain_length": report.chain_length},
            )
        )
    elif report.chain_ok is False:
        result.add(
            CheckResult(
                name="Certificate chain",
                status=Status.ERROR,
                severity=Severity.ERROR,
                message=report.chain_message,
                confidence=Confidence.LIKELY,
                details={"chain_length": report.chain_length},
                recommendation=(
                    "Install the missing intermediate certificate on the server. "
                    "A missing intermediate is a frequent cause of 'unable to get local "
                    "issuer certificate' on clients."
                ),
            )
        )
    elif report.chain_message:
        result.add(
            CheckResult(
                name="Certificate chain",
                status=Status.UNKNOWN,
                severity=Severity.INFO,
                message=report.chain_message,
                confidence=Confidence.INDICATIVE,
            )
        )

    remaining = report.remaining_days
    if remaining is not None:
        if remaining < 0:
            result.add(
                CheckResult(
                    name="Certificate validity",
                    status=Status.ERROR,
                    severity=Severity.ERROR,
                    message=(
                        f"The certificate expired on {report.not_after:%Y-%m-%d} "
                        f"({humanize_ttl(-remaining * 86400)} ago)."
                    ),
                    details={
                        "not_after": report.not_after,
                        "remaining_days": round(remaining, 2),
                    },
                    recommendation="Renew the certificate immediately.",
                )
            )
        elif remaining < options.critical_days:
            result.add(
                CheckResult(
                    name="Certificate validity",
                    status=Status.ERROR,
                    severity=Severity.ERROR,
                    message=(
                        f"The certificate expires on {report.not_after:%Y-%m-%d}, "
                        f"in {humanize_ttl(remaining * 86400)}."
                    ),
                    details={
                        "not_after": report.not_after,
                        "remaining_days": round(remaining, 2),
                    },
                    recommendation="Schedule the certificate renewal now.",
                )
            )
        elif remaining < options.warn_days:
            result.add(
                CheckResult(
                    name="Certificate validity",
                    status=Status.WARNING,
                    severity=Severity.WARNING,
                    message=(
                        f"The certificate expires on {report.not_after:%Y-%m-%d}, "
                        f"in {humanize_ttl(remaining * 86400)}."
                    ),
                    details={
                        "not_after": report.not_after,
                        "remaining_days": round(remaining, 2),
                    },
                    recommendation="Schedule the certificate renewal.",
                )
            )
        else:
            result.add(
                CheckResult(
                    name="Certificate validity",
                    status=Status.OK,
                    severity=Severity.OK,
                    message=(
                        f"Valid until {report.not_after:%Y-%m-%d} "
                        f"({humanize_ttl(remaining * 86400)} remaining)."
                    ),
                    details={
                        "not_before": report.not_before,
                        "not_after": report.not_after,
                        "remaining_days": round(remaining, 2),
                    },
                )
            )

    if report.subject:
        result.add(
            CheckResult(
                name="Certificate identity",
                status=Status.OK,
                severity=Severity.INFO,
                message=f"Subject: {report.subject}",
                details={
                    "subject": report.subject,
                    "issuer": report.issuer,
                    "serial": report.serial,
                    "san": report.san,
                    "key_type": report.key_type,
                    "key_size": report.key_size,
                    "signature_algorithm": report.signature_algorithm,
                },
            )
        )

    result.summary = {
        "reachable": True,
        "tls": True,
        "protocol": report.protocol,
        "cipher": report.cipher,
        "hostname_match": report.hostname_match,
        "chain_ok": report.chain_ok,
        "remaining_days": None if remaining is None else round(remaining, 2),
        "expires_at": report.not_after.isoformat() if report.not_after else None,
    }
    return result


def analyze_tls(
    host: str,
    port: int = 443,
    timeout: float = 10.0,
    sni: str | None = None,
    ca_file: str | None = None,
    warn_days: int = 30,
    critical_days: int = 7,
    probe_versions: bool = True,
    probe_ciphers: bool = False,
    check_sni: bool = False,
    diagnose_invalid: bool = True,
) -> tuple[TlsReport, ToolResult]:
    """Convenience wrapper that analyses one target and returns both objects."""
    target = validate_host(host)
    port_number = validate_port(port)
    budget = validate_timeout(timeout)
    options = TlsOptions(
        host=target,
        port=port_number,
        timeout=budget,
        sni=sni,
        ca_file=ca_file,
        warn_days=warn_days,
        critical_days=critical_days,
        probe_versions=probe_versions,
        probe_ciphers=probe_ciphers,
        check_sni=check_sni,
        diagnose_invalid=diagnose_invalid,
    )
    analyzer = TlsAnalyzer(options)
    report = analyzer.analyze()
    if report.handshake_ok and options.probe_versions:
        supported, unsupported = analyzer.probe_versions()
        report.supported_versions = supported
        report.unsupported_versions = unsupported
    if report.handshake_ok and options.probe_ciphers:
        report.accepted_ciphers = analyzer.probe_ciphers()
    result = build_result(report, options)
    return report, result


def default_ports() -> dict[str, int]:
    """Return the most common TLS ports used by infrastructure appliances."""
    return {
        "https": 443,
        "http-alt": 8080,
        "smtp": 587,
        "imap": 993,
        "pop3": 995,
        "ldaps": 636,
        "vpn-ike": 500,
        "vpn-tls": 4500,
    }


def expiry_window(days: int) -> timedelta:
    """Return a :class:`timedelta` covering ``days`` days."""
    return timedelta(days=days)

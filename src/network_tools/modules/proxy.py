#   File:       proxy.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Enterprise proxy diagnostic.

The legacy script ``Use_Proxy/request_site.py`` was a hard coded Tor client
that fetched a single ``.onion`` address. This module replaces it with a real
proxy diagnostic: it measures a target directly and through a proxy, compares
both paths and classifies what it finds.

The interesting part of an enterprise proxy is not that it works, but what it
does to the traffic. A proxy that terminates TLS re-issues the certificate with
its own issuer. The comparison therefore reports the certificate issuer, the
negotiated TLS version and the response headers of both paths, and a different
issuer is reported as the classic TLS interception signature.

Rules
-----
* Every request uses an explicit timeout and a custom user agent.
* Proxy credentials are never written to a log message or to the report, the
  password is masked everywhere.
* A failed request is classified (DNS, refused, TLS, 407, timeout, HTTP error)
  and never raises out of the module.
"""

from __future__ import annotations

import socket
import ssl
import time
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urlsplit

# ``proxy_bypass_environment`` exists in the standard library but is missing
# from the type stubs, the ignore only silences that gap.
from urllib.request import (  # type: ignore[attr-defined]
    proxy_bypass,
    proxy_bypass_environment,
)

import httpx

from network_tools.core.exceptions import ToolUnavailableError, ValidationError
from network_tools.core.logging import get_logger
from network_tools.core.models import CheckResult, Confidence, Severity, Status, ToolResult
from network_tools.core.validation import validate_timeout, validate_url

__all__ = [
    "ERROR_RECOMMENDATIONS",
    "USER_AGENT",
    "ProxyObservation",
    "ProxyReport",
    "analyze_proxy",
    "build_result",
    "mask_url",
]

LOGGER = get_logger(__name__)

USER_AGENT = "network-tools-proxy-diagnostic/0.2"

ALLOWED_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")

ALLOWED_PROXY_SCHEMES = ("http", "https", "socks5", "socks5h")

ERROR_RECOMMENDATIONS: dict[str, str] = {
    "dns_error": (
        "Check the name resolution of the target: DNS server, search domain and split horizon DNS."
    ),
    "connection_refused": (
        "The peer actively refused the connection. Verify that the service is "
        "listening on that port and that no policy blocks the source."
    ),
    "tls_error": (
        "The TLS handshake failed. Check the certificate chain, the hostname and "
        "any TLS inspection device in the path."
    ),
    "proxy_auth_required": (
        "The proxy demands credentials. Pass them as http://user:password@proxy:port."
    ),
    "proxy_error": (
        "The proxy could not be reached or rejected the request. Verify address, "
        "port and protocol of the proxy."
    ),
    "timeout": (
        "The request exceeded the timeout. Raise the timeout or look for a "
        "filtering device on the path."
    ),
    "http_error": (
        "The server answered with an error status. Check the target service and the proxy policy."
    ),
    "connection_error": (
        "The connection failed. Check routing, firewall policy and the availability of the target."
    ),
    "too_many_redirects": "The server redirects endlessly. Check the redirect policy.",
    "unsupported_protocol": "The URL scheme is not supported by the HTTP client.",
    "invalid_url": "The URL could not be parsed.",
    "unknown_error": "Repeat the measurement and check the network path to the target.",
}


@dataclass(slots=True)
class ProxyObservation:
    """The result of a single measurement, direct or proxied."""

    mode: str = ""
    url: str = ""
    ok: bool = False
    status_code: int | None = None
    server: str | None = None
    issuer: str | None = None
    tls_version: str | None = None
    remote_ip: str | None = None
    elapsed_ms: float | None = None
    via: str | None = None
    error: str | None = None
    error_type: str | None = None
    headers: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON serialisable representation."""
        return asdict(self)


@dataclass(slots=True)
class ProxyReport:
    """Structured result of one proxy diagnostic."""

    url: str = ""
    proxy: str | None = None
    direct: ProxyObservation | None = None
    proxied: ProxyObservation | None = None
    comparison: dict[str, Any] = field(default_factory=dict)
    no_proxy_match: bool | None = None
    no_proxy_note: str = ""
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON serialisable representation."""
        return {
            "url": self.url,
            "proxy": self.proxy,
            "direct": self.direct.to_dict() if self.direct is not None else None,
            "proxied": self.proxied.to_dict() if self.proxied is not None else None,
            "comparison": dict(self.comparison),
            "no_proxy_match": self.no_proxy_match,
            "no_proxy_note": self.no_proxy_note,
            "errors": list(self.errors),
        }


# ----------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------
def mask_url(url: str) -> str:
    """Return ``url`` with the password replaced by a placeholder."""
    try:
        parts = urlsplit(url)
    except ValueError:  # pragma: no cover - defensive
        return url
    if not parts.username and not parts.password:
        return url
    host = parts.hostname or ""
    if parts.port:
        host = f"{host}:{parts.port}"
    user = parts.username or ""
    if parts.password:
        return f"{parts.scheme}://{user}:***@{host}{parts.path}"
    return f"{parts.scheme}://{user}@{host}{parts.path}"


def _require_socks() -> None:
    """Raise a clear error when the optional SOCKS support is missing."""
    try:
        import socksio  # noqa: F401
    except ImportError as exc:
        raise ToolUnavailableError(
            "SOCKS5 proxy support requires the optional 'socksio' package. "
            "Install it with 'pip install httpx[socks]' or 'pip install socksio'."
        ) from exc


def _normalize_proxy(proxy: str | None) -> str | None:
    """Validate the proxy URL and return it in normalised form."""
    if proxy is None:
        return None
    candidate = proxy.strip()
    if not candidate:
        raise ValidationError("A proxy URL must not be empty.")
    if "://" not in candidate:
        candidate = f"http://{candidate}"
    parts = urlsplit(candidate)
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_PROXY_SCHEMES:
        raise ValidationError(
            f"Unsupported proxy scheme '{parts.scheme}'. "
            f"Use one of: {', '.join(ALLOWED_PROXY_SCHEMES)}."
        )
    if not parts.hostname:
        raise ValidationError(f"'{proxy}' does not contain a proxy host.")
    if scheme in ("socks5", "socks5h"):
        _require_socks()
    return candidate


def _validate_method(method: str) -> str:
    """Validate the HTTP method."""
    candidate = str(method).strip().upper()
    if candidate not in ALLOWED_METHODS:
        raise ValidationError(
            f"Unsupported HTTP method '{method}'. Allowed: {', '.join(ALLOWED_METHODS)}."
        )
    return candidate


def _parse_headers(headers: list[str] | None) -> dict[str, str]:
    """Parse ``Name: value`` header strings."""
    parsed: dict[str, str] = {}
    for header in headers or []:
        if ":" not in header:
            raise ValidationError(f"The header '{header}' must use the 'Name: value' format.")
        name, _, value = header.partition(":")
        name = name.strip()
        if not name:
            raise ValidationError(f"The header '{header}' does not contain a name.")
        parsed[name] = value.strip()
    return parsed


def _format_name(name: Any) -> str:
    """Render an X.509 name as ``CN=..., O=...``."""
    parts: list[str] = []
    for attribute in name:
        oid = getattr(attribute.oid, "_name", str(attribute.oid))
        parts.append(f"{oid}={attribute.value}")
    return ", ".join(parts)


def _format_rdn(entries: Any) -> str:
    """Render the issuer of a ``getpeercert()`` result."""
    parts: list[str] = []
    for group in entries or ():
        for key, value in group:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def _issuer_from_der(der: bytes) -> str | None:
    """Return the issuer of a DER encoded certificate."""
    try:
        from cryptography import x509
    except ImportError:  # pragma: no cover - cryptography is a hard dependency
        return None
    try:
        certificate = x509.load_der_x509_certificate(der)
    except Exception:  # pragma: no cover - malformed certificate
        return None
    return _format_name(certificate.issuer)


def _tls_details(response: httpx.Response) -> tuple[str | None, str | None]:
    """Return the negotiated TLS version and the issuer of the peer certificate."""
    stream = response.extensions.get("network_stream")
    if stream is None:
        return None, None
    try:
        ssl_object = stream.get_extra_info("ssl_object")
    except Exception:  # pragma: no cover - defensive
        return None, None
    if ssl_object is None:
        return None, None
    version: str | None = None
    try:
        version = ssl_object.version()
    except Exception:  # pragma: no cover - defensive
        version = None
    issuer: str | None = None
    try:
        der = ssl_object.getpeercert(True)
    except Exception:  # pragma: no cover - defensive
        der = b""
    if der:
        issuer = _issuer_from_der(der)
    if issuer is None:
        try:
            certificate = ssl_object.getpeercert()
        except Exception:  # pragma: no cover - defensive
            certificate = None
        if isinstance(certificate, dict) and certificate.get("issuer"):
            issuer = _format_rdn(certificate["issuer"])
    return version, issuer


def _remote_ip(response: httpx.Response) -> str | None:
    """Return the IP address the connection was actually made to."""
    stream = response.extensions.get("network_stream")
    if stream is None:
        return None
    try:
        address = stream.get_extra_info("server_addr")
    except Exception:  # pragma: no cover - defensive
        return None
    if isinstance(address, tuple) and address:
        return str(address[0])
    return None


def _exception_chain(exc: BaseException) -> list[BaseException]:
    """Return the exception and its causes."""
    chain: list[BaseException] = []
    current: BaseException | None = exc
    while current is not None and len(chain) < 8:
        chain.append(current)
        current = current.__cause__ or current.__context__
    return chain


def _classify_exception(exc: BaseException) -> tuple[str, str]:
    """Map an exception to a stable error type and a readable message."""
    chain = _exception_chain(exc)
    for item in chain:
        if isinstance(item, socket.gaierror):
            return "dns_error", f"The name could not be resolved: {item}"
        if isinstance(item, ssl.SSLCertVerificationError):
            return "tls_error", f"The certificate could not be validated: {item}"
        if isinstance(item, ssl.SSLError):
            return "tls_error", f"The TLS handshake failed: {item}"
        if isinstance(item, ConnectionRefusedError):
            return "connection_refused", f"The connection was refused: {item}"
    for item in chain:
        if isinstance(item, httpx.TimeoutException):
            return "timeout", f"The request timed out: {item}"
        if isinstance(item, httpx.ProxyError):
            if "407" in str(item):
                return "proxy_auth_required", (
                    "The proxy answered with HTTP 407 (Proxy Authentication Required)."
                )
            return "proxy_error", f"The proxy rejected the request: {item}"
        if isinstance(item, httpx.TooManyRedirects):
            return "too_many_redirects", f"Too many redirects: {item}"
        if isinstance(item, httpx.UnsupportedProtocol):
            return "unsupported_protocol", f"The protocol is not supported: {item}"
        if isinstance(item, httpx.InvalidURL):
            return "invalid_url", f"The URL is invalid: {item}"
        if isinstance(item, httpx.ConnectError):
            return "connection_error", f"The connection failed: {item}"
        if isinstance(item, TimeoutError):
            return "timeout", f"The request timed out: {item}"
        if isinstance(item, httpx.TransportError):
            return "connection_error", f"The request failed: {item}"
    return "unknown_error", f"The request failed: {exc}"


def _build_client(
    proxy_url: str | None,
    timeout: float,
    verify_tls: bool,
    headers: dict[str, str],
) -> httpx.Client:
    """Create an HTTP client with an explicit timeout and a custom user agent."""
    options: dict[str, Any] = {
        "timeout": httpx.Timeout(timeout),
        "verify": verify_tls,
        "headers": headers,
        "trust_env": False,
        "follow_redirects": False,
    }
    if proxy_url:
        options["proxy"] = proxy_url
    return httpx.Client(**options)


def _probe(client: httpx.Client, method: str, url: str, mode: str) -> ProxyObservation:
    """Perform one request and record everything that is interesting about it."""
    observation = ProxyObservation(mode=mode, url=mask_url(url))
    started = time.perf_counter()
    try:
        response = client.request(method, url)
    except Exception as exc:
        observation.elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        error_type, message = _classify_exception(exc)
        observation.error_type = error_type
        observation.error = message
        LOGGER.debug("The %s request failed: %s (%s)", mode, message, error_type)
        return observation
    observation.elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
    observation.status_code = response.status_code
    observation.headers = dict(response.headers)
    observation.server = response.headers.get("server")
    observation.via = response.headers.get("via")
    observation.remote_ip = _remote_ip(response)
    tls_version, issuer = _tls_details(response)
    observation.tls_version = tls_version
    observation.issuer = issuer
    if response.status_code == 407:
        observation.ok = False
        observation.error_type = "proxy_auth_required"
        observation.error = "The proxy answered with HTTP 407 (Proxy Authentication Required)."
    elif response.status_code >= 400:
        observation.ok = False
        observation.error_type = "http_error"
        observation.error = (
            f"The server answered with HTTP {response.status_code} {response.reason_phrase}."
        )
    else:
        observation.ok = True
    return observation


def _build_comparison(
    direct: ProxyObservation | None,
    proxied: ProxyObservation | None,
) -> dict[str, Any]:
    """Compare the direct and the proxied measurement."""
    comparison: dict[str, Any] = {
        "status_differs": None,
        "latency_delta_ms": None,
        "issuer_differs": None,
        "tls_version_differs": None,
        "same_server": None,
        "via_present": bool(proxied is not None and proxied.via),
        "mitm_suspected": False,
        "summary": "",
    }
    if direct is None or proxied is None:
        comparison["summary"] = (
            "A direct and a proxied measurement are required for a meaningful comparison."
        )
        return comparison
    if direct.status_code is not None and proxied.status_code is not None:
        comparison["status_differs"] = direct.status_code != proxied.status_code
    if direct.elapsed_ms is not None and proxied.elapsed_ms is not None:
        comparison["latency_delta_ms"] = round(proxied.elapsed_ms - direct.elapsed_ms, 2)
    if direct.issuer and proxied.issuer:
        comparison["issuer_differs"] = direct.issuer != proxied.issuer
    if direct.tls_version and proxied.tls_version:
        comparison["tls_version_differs"] = direct.tls_version != proxied.tls_version
    if direct.server and proxied.server:
        comparison["same_server"] = direct.server == proxied.server
    comparison["mitm_suspected"] = bool(comparison["issuer_differs"])
    parts: list[str] = []
    if comparison["status_differs"]:
        parts.append(
            f"the status differs (direct {direct.status_code}, proxied {proxied.status_code})"
        )
    if comparison["latency_delta_ms"] is not None:
        delta = float(comparison["latency_delta_ms"])
        parts.append(f"the proxy adds {delta:+.0f} ms")
    if comparison["issuer_differs"]:
        parts.append(
            f"the certificate issuer differs (direct '{direct.issuer}', proxied '{proxied.issuer}')"
        )
    elif direct.issuer and proxied.issuer:
        parts.append("both paths present the same certificate issuer")
    if comparison["tls_version_differs"]:
        parts.append(
            f"the TLS version differs (direct {direct.tls_version}, proxied {proxied.tls_version})"
        )
    if comparison["same_server"] is False:
        parts.append(
            f"the server header differs (direct '{direct.server}', proxied '{proxied.server}')"
        )
    if not parts:
        parts.append("the direct and the proxied path behave identically")
    comparison["summary"] = "; ".join(parts) + "."
    return comparison


def _no_proxy_evaluation(host: str, has_proxy: bool) -> tuple[bool | None, bool, str]:
    """Evaluate the NO_PROXY configuration for the target host.

    Returns the bypass decision of the environment, a finding flag and a human
    readable note.
    """
    try:
        environment_bypass = proxy_bypass_environment(host)
    except Exception as exc:  # pragma: no cover - defensive
        return None, False, f"The NO_PROXY configuration could not be evaluated: {exc}"
    try:
        system_bypass = proxy_bypass(host)
    except Exception:  # pragma: no cover - defensive
        system_bypass = None
    if environment_bypass and has_proxy:
        finding = True
        note = (
            f"'{host}' is listed in NO_PROXY and would be reached directly, but the "
            "request was explicitly routed through the proxy."
        )
    elif environment_bypass:
        finding = False
        note = f"'{host}' is listed in NO_PROXY, the direct connection is the expected path."
    elif has_proxy:
        finding = False
        note = (
            f"'{host}' is not listed in NO_PROXY, routing it through the proxy is "
            "consistent with the environment configuration."
        )
    else:
        finding = True
        note = (
            f"'{host}' is not listed in NO_PROXY, so an environment proxy would normally "
            "be used, but this measurement went out directly."
        )
    if system_bypass is not None and system_bypass != environment_bypass:
        note += " The operating system proxy settings disagree with the NO_PROXY variable."
    return environment_bypass, finding, note


# ----------------------------------------------------------------------
# result building
# ----------------------------------------------------------------------
def _observation_check(name: str, observation: ProxyObservation | None) -> CheckResult:
    """Build the check result of a single measurement."""
    if observation is None:
        return CheckResult(
            name=name,
            status=Status.SKIPPED,
            severity=Severity.INFO,
            message="The measurement was not requested.",
            confidence=Confidence.CONFIRMED,
        )
    details: dict[str, Any] = {
        "status_code": observation.status_code,
        "elapsed_ms": observation.elapsed_ms,
        "server": observation.server,
        "via": observation.via,
        "issuer": observation.issuer,
        "tls_version": observation.tls_version,
        "remote_ip": observation.remote_ip,
        "error_type": observation.error_type,
    }
    if observation.ok:
        message = (
            f"HTTP {observation.status_code} in {observation.elapsed_ms:.0f} ms"
            if observation.elapsed_ms is not None
            else f"HTTP {observation.status_code}"
        )
        return CheckResult(
            name=name,
            status=Status.OK,
            severity=Severity.OK,
            message=f"The request succeeded with {message}.",
            confidence=Confidence.CONFIRMED,
            details=details,
        )
    return CheckResult(
        name=name,
        status=Status.ERROR,
        severity=Severity.ERROR,
        message=observation.error or "The request failed.",
        confidence=Confidence.CONFIRMED,
        details=details,
        recommendation=ERROR_RECOMMENDATIONS.get(
            observation.error_type or "", ERROR_RECOMMENDATIONS["unknown_error"]
        ),
    )


def build_result(report: ProxyReport) -> ToolResult:
    """Convert a :class:`ProxyReport` into the common result envelope."""
    result = ToolResult(tool="proxy", target=report.url)
    result.data = report.to_dict()

    result.add(_observation_check("Direct connection", report.direct))
    result.add(_observation_check("Proxied connection", report.proxied))

    comparison = report.comparison
    mitm_suspected = bool(comparison.get("mitm_suspected"))
    summary_text = str(comparison.get("summary") or "No comparison was possible.")
    result.add(
        CheckResult(
            name="Proxy comparison",
            status=Status.WARNING if mitm_suspected else Status.OK,
            severity=Severity.WARNING if mitm_suspected else Severity.INFO,
            message=summary_text,
            confidence=Confidence.LIKELY if mitm_suspected else Confidence.CONFIRMED,
            details=dict(comparison),
            recommendation=(
                "The proxy presents a certificate of its own issuer. Add the "
                "inspection CA to the trust store or exclude the host from the "
                "proxy."
                if mitm_suspected
                else None
            ),
        )
    )

    mismatch = (report.no_proxy_match is True and report.proxy is not None) or (
        report.no_proxy_match is False and report.proxy is None
    )
    result.add(
        CheckResult(
            name="NO_PROXY configuration",
            status=Status.WARNING if mismatch else Status.OK,
            severity=Severity.WARNING if mismatch else Severity.INFO,
            message=report.no_proxy_note or "The NO_PROXY configuration was not evaluated.",
            confidence=Confidence.CONFIRMED,
            details={
                "no_proxy_match": report.no_proxy_match,
                "proxy_configured": report.proxy is not None,
            },
            recommendation=(
                "Align the proxy configuration with the NO_PROXY variable so that "
                "excluded hosts are really reached directly."
                if mismatch
                else None
            ),
        )
    )

    direct_ok = bool(report.direct is not None and report.direct.ok)
    proxy_ok = None if report.proxied is None else bool(report.proxied.ok)
    result.summary = {
        "direct_ok": direct_ok,
        "proxy_ok": proxy_ok,
        "latency_delta_ms": comparison.get("latency_delta_ms"),
        "issuer_differs": comparison.get("issuer_differs"),
        "status_differs": comparison.get("status_differs"),
        "tls_version_differs": comparison.get("tls_version_differs"),
        "same_server": comparison.get("same_server"),
        "no_proxy_match": report.no_proxy_match,
        "mitm_suspected": mitm_suspected,
        "error_count": len(report.errors),
    }
    return result


# ----------------------------------------------------------------------
# public entry point
# ----------------------------------------------------------------------
def analyze_proxy(
    url: str,
    proxy: str | None = None,
    compare_direct: bool = True,
    timeout: float = 10.0,
    method: str = "GET",
    headers: list[str] | None = None,
    verify_tls: bool = True,
) -> tuple[ProxyReport, ToolResult]:
    """Measure a target directly and through a proxy and compare both paths.

    Parameters
    ----------
    url:
        The target URL. ``http`` and ``https`` are supported.
    proxy:
        Optional proxy URL, for example ``http://proxy.corp:3128`` or
        ``socks5://127.0.0.1:9050``. Credentials may be embedded as
        ``http://user:password@proxy.corp:3128`` and are masked in the report.
    compare_direct:
        Whether the direct measurement is performed.
    timeout:
        Timeout of the request in seconds.
    method:
        HTTP method used for the measurement.
    headers:
        Additional headers in the ``Name: value`` format.
    verify_tls:
        Whether the certificate of the target is validated.

    Returns
    -------
    tuple[ProxyReport, ToolResult]
        The structured report and the common result envelope.
    """
    target = validate_url(url)
    request_timeout = validate_timeout(timeout)
    http_method = _validate_method(method)
    request_headers = _parse_headers(headers)
    proxy_url = _normalize_proxy(proxy)

    report = ProxyReport(url=mask_url(target), proxy=mask_url(proxy_url) if proxy_url else None)

    client_headers = {"User-Agent": USER_AGENT}
    client_headers.update(request_headers)

    if compare_direct:
        with _build_client(None, request_timeout, verify_tls, client_headers) as client:
            report.direct = _probe(client, http_method, target, "direct")
    if proxy_url:
        with _build_client(proxy_url, request_timeout, verify_tls, client_headers) as client:
            report.proxied = _probe(client, http_method, target, "proxied")

    report.comparison = _build_comparison(report.direct, report.proxied)

    host = urlsplit(target).hostname or ""
    no_proxy_match, _, note = _no_proxy_evaluation(host, proxy_url is not None)
    report.no_proxy_match = no_proxy_match
    report.no_proxy_note = note

    for observation in (report.direct, report.proxied):
        if observation is not None and observation.error:
            report.errors.append(f"{observation.mode}: {observation.error}")

    result = build_result(report)
    return report, result

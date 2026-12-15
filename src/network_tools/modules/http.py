#   File:       http.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""HTTP diagnostic tool.

The tool walks through the phases of a web connection and measures each of
them separately, so that a slow or broken connection can be narrowed down to
the layer that causes it:

1. DNS resolution
2. TCP connection
3. TLS handshake
4. HTTP request (including the redirect chain)
5. Response analysis

This replaces the two legacy scripts ``get_conn_01.py`` and ``get_conn_02.py``,
which did the same thing with two different HTTP stacks, without timeouts and
with an endless loop.
"""

from __future__ import annotations

import socket
import ssl
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse, urlunparse

from network_tools.core.exceptions import ValidationError
from network_tools.core.logging import get_logger
from network_tools.core.models import CheckResult, Confidence, Severity, Status, ToolResult
from network_tools.core.utils import format_bytes
from network_tools.core.validation import validate_timeout, validate_url

__all__ = [
    "HttpOptions",
    "HttpPhase",
    "HttpReport",
    "analyze_http",
]

LOGGER = get_logger(__name__)

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/122.0 Safari/537.36 nettools/0.2"
)

SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
)

PROXY_HINTS = ("via", "x-forwarded-for", "x-forwarded-proto", "x-cache", "cf-ray", "x-amz-cf-id")


@dataclass(slots=True)
class HttpOptions:
    """Configuration of one HTTP diagnostic run."""

    url: str
    method: str = "GET"
    timeout: float = 10.0
    headers: list[str] = field(default_factory=list)
    proxy: str | None = None
    follow_redirects: bool = True
    max_redirects: int = 10
    verify_tls: bool = True
    body: str | None = None
    body_preview: int = 512


@dataclass(slots=True)
class HttpPhase:
    """One measured phase of the web connection."""

    name: str
    status: Status = Status.OK
    duration_ms: float | None = None
    detail: str = ""
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON serialisable representation."""
        return {
            "name": self.name,
            "status": self.status.value,
            "duration_ms": None if self.duration_ms is None else round(self.duration_ms, 3),
            "detail": self.detail,
            "error": self.error,
        }


@dataclass(slots=True)
class HttpReport:
    """Structured result of one HTTP diagnostic run."""

    url: str = ""
    final_url: str = ""
    method: str = "GET"
    status_code: int | None = None
    status_text: str = ""
    phases: list[HttpPhase] = field(default_factory=list)
    timings: dict[str, float] = field(default_factory=dict)
    redirect_chain: list[dict[str, Any]] = field(default_factory=list)
    response_headers: dict[str, str] = field(default_factory=dict)
    request_headers: dict[str, str] = field(default_factory=dict)
    body_size: int | None = None
    body_preview: str = ""
    server: str | None = None
    tls_version: str | None = None
    tls_cipher: str | None = None
    remote_ip: str | None = None
    proxy: str | None = None
    error: str | None = None
    error_type: str | None = None
    security_headers: list[str] = field(default_factory=list)
    proxy_hints: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON serialisable representation."""
        return {
            "url": self.url,
            "final_url": self.final_url,
            "method": self.method,
            "status_code": self.status_code,
            "status_text": self.status_text,
            "phases": [phase.to_dict() for phase in self.phases],
            "timings": {key: round(value, 3) for key, value in self.timings.items()},
            "redirect_chain": self.redirect_chain,
            "response_headers": self.response_headers,
            "request_headers": self.request_headers,
            "body_size": self.body_size,
            "body_preview": self.body_preview,
            "server": self.server,
            "tls_version": self.tls_version,
            "tls_cipher": self.tls_cipher,
            "remote_ip": self.remote_ip,
            "proxy": self.proxy,
            "error": self.error,
            "error_type": self.error_type,
            "security_headers": self.security_headers,
            "proxy_hints": self.proxy_hints,
        }


def _parse_headers(raw: list[str] | None) -> dict[str, str]:
    """Parse ``Name: value`` pairs supplied on the command line."""
    headers: dict[str, str] = {}
    for entry in raw or []:
        if ":" not in entry:
            raise ValidationError(f"Custom header '{entry}' must use the 'Name: value' format.")
        name, _, value = entry.partition(":")
        headers[name.strip()] = value.strip()
    return headers


def _phase_dns(url: str, report: HttpReport) -> None:
    """Resolve the hostname and measure the resolution time."""
    host = urlparse(url).hostname or ""
    port = urlparse(url).port or (443 if urlparse(url).scheme == "https" else 80)
    started = time.perf_counter()
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        report.phases.append(
            HttpPhase(
                name="DNS resolution",
                status=Status.ERROR,
                detail=f"{host} could not be resolved",
                error=f"{exc.strerror or exc}",
            )
        )
        report.error_type = "dns_error"
        report.error = f"Name resolution for '{host}' failed: {exc.strerror or exc}"
        return
    elapsed = (time.perf_counter() - started) * 1000
    addresses = sorted({str(info[4][0]) for info in infos})
    report.remote_ip = addresses[0] if addresses else None
    report.timings["dns_ms"] = elapsed
    report.phases.append(
        HttpPhase(
            name="DNS resolution",
            status=Status.OK,
            duration_ms=elapsed,
            detail=f"{host} -> {', '.join(addresses)}",
        )
    )


def _phase_tcp(url: str, report: HttpReport, timeout: float) -> bool:
    """Open a TCP connection to the target and measure the connect time."""
    parsed = urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    started = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            elapsed = (time.perf_counter() - started) * 1000
            report.timings["tcp_ms"] = elapsed
            report.phases.append(
                HttpPhase(
                    name="TCP connection",
                    status=Status.OK,
                    duration_ms=elapsed,
                    detail=f"connected to {host}:{port}",
                )
            )
            return True
    except TimeoutError:
        report.phases.append(
            HttpPhase(
                name="TCP connection",
                status=Status.ERROR,
                detail=f"no answer from {host}:{port}",
                error="connection timed out",
            )
        )
        report.error_type = "timeout"
        report.error = f"TCP connection to {host}:{port} timed out."
        return False
    except OSError as exc:
        report.phases.append(
            HttpPhase(
                name="TCP connection",
                status=Status.ERROR,
                detail=f"connection to {host}:{port} failed",
                error=str(exc),
            )
        )
        report.error_type = "connection_error"
        report.error = f"TCP connection to {host}:{port} failed: {exc}"
        return False


def _phase_tls(url: str, report: HttpReport, timeout: float) -> None:
    """Perform a TLS handshake and measure its duration."""
    if urlparse(url).scheme != "https":
        report.phases.append(
            HttpPhase(name="TLS handshake", status=Status.SKIPPED, detail="plain HTTP")
        )
        return
    parsed = urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port or 443
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    started = time.perf_counter()
    try:
        with (
            socket.create_connection((host, port), timeout=timeout) as raw_socket,
            context.wrap_socket(raw_socket, server_hostname=host) as tls_socket,
        ):
            elapsed = (time.perf_counter() - started) * 1000
            cipher = tls_socket.cipher()
            report.tls_version = tls_socket.version()
            report.tls_cipher = cipher[0] if cipher else None
            report.timings["tls_ms"] = elapsed
            report.phases.append(
                HttpPhase(
                    name="TLS handshake",
                    status=Status.OK,
                    duration_ms=elapsed,
                    detail=f"{report.tls_version} / {report.tls_cipher}",
                )
            )
    except ssl.SSLError as exc:
        report.phases.append(
            HttpPhase(
                name="TLS handshake",
                status=Status.ERROR,
                detail="TLS negotiation failed",
                error=str(exc),
            )
        )
        report.error_type = "tls_error"
        report.error = f"TLS handshake failed: {exc}"
    except (TimeoutError, OSError) as exc:
        report.phases.append(
            HttpPhase(
                name="TLS handshake",
                status=Status.ERROR,
                detail="TLS handshake failed",
                error=str(exc),
            )
        )
        report.error_type = "tls_error"
        report.error = f"TLS handshake failed: {exc}"


def _classify_status(code: int | None) -> tuple[Status, Severity, str]:
    """Map an HTTP status code to a severity and a short interpretation."""
    if code is None:
        return Status.ERROR, Severity.ERROR, "No HTTP response received."
    if 200 <= code < 300:
        return Status.OK, Severity.OK, "The request was answered successfully."
    if 300 <= code < 400:
        return Status.WARNING, Severity.WARNING, "The request was redirected."
    if 400 <= code < 500:
        return Status.ERROR, Severity.ERROR, "The server rejected the request (client error)."
    if 500 <= code < 600:
        return Status.ERROR, Severity.ERROR, "The server failed while processing the request."
    return Status.WARNING, Severity.WARNING, f"Unexpected status code {code}."


def analyze_http(options: HttpOptions) -> tuple[HttpReport, ToolResult]:
    """Run the full HTTP diagnostic and return the report and result."""
    url = validate_url(options.url)
    timeout = validate_timeout(options.timeout)
    custom_headers = _parse_headers(options.headers)
    report = HttpReport(url=url, method=options.method.upper(), proxy=options.proxy)

    _phase_dns(url, report)
    if report.error_type == "dns_error":
        return report, _build_result(report)

    if _phase_tcp(url, report, timeout):
        _phase_tls(url, report, timeout)

    try:
        import httpx
    except ImportError:  # pragma: no cover - httpx is a hard dependency
        report.error = "httpx is not installed, the HTTP request could not be executed."
        report.error_type = "missing_dependency"
        return report, _build_result(report)

    client_kwargs: dict[str, Any] = {
        "timeout": timeout,
        "follow_redirects": options.follow_redirects,
        "max_redirects": options.max_redirects,
        "verify": options.verify_tls,
        "http2": False,
    }
    if options.proxy:
        client_kwargs["proxy"] = options.proxy

    request_headers = {"User-Agent": DEFAULT_USER_AGENT, **custom_headers}
    report.request_headers = request_headers

    started = time.perf_counter()
    try:
        with httpx.Client(**client_kwargs) as client:
            request = client.build_request(
                options.method.upper(),
                url,
                headers=request_headers,
                content=options.body.encode("utf-8") if options.body else None,
            )
            response = client.send(request, stream=True)
            ttfb = (time.perf_counter() - started) * 1000
            report.timings["ttfb_ms"] = ttfb
            report.status_code = response.status_code
            report.status_text = response.reason_phrase
            report.final_url = str(response.url)
            report.response_headers = dict(response.headers.items())
            report.server = response.headers.get("server")
            for redirect in response.history:
                report.redirect_chain.append(
                    {
                        "status": redirect.status_code,
                        "from": str(redirect.url),
                        "to": redirect.headers.get("location", ""),
                    }
                )
            body = response.read()
            response.close()
            report.body_size = len(body)
            report.body_preview = body[: options.body_preview].decode("utf-8", errors="replace")
            total = (time.perf_counter() - started) * 1000
            report.timings["total_ms"] = total
            report.phases.append(
                HttpPhase(
                    name="HTTP request",
                    status=Status.OK,
                    duration_ms=ttfb,
                    detail=(
                        f"{options.method.upper()} {report.final_url} -> {response.status_code}"
                    ),
                )
            )
    except httpx.TooManyRedirects as exc:
        report.error_type = "too_many_redirects"
        report.error = f"Redirect loop detected: {exc}"
        report.phases.append(
            HttpPhase(
                name="HTTP request",
                status=Status.ERROR,
                detail="too many redirects",
                error=str(exc),
            )
        )
    except httpx.ConnectError as exc:
        report.error_type = "connection_error"
        report.error = f"Connection failed: {exc}"
        report.phases.append(
            HttpPhase(
                name="HTTP request",
                status=Status.ERROR,
                detail="connection failed",
                error=str(exc),
            )
        )
    except httpx.TimeoutException as exc:
        report.error_type = "timeout"
        report.error = f"The request timed out after {timeout:g}s: {exc}"
        report.phases.append(
            HttpPhase(
                name="HTTP request",
                status=Status.ERROR,
                detail="request timed out",
                error=str(exc),
            )
        )
    except httpx.HTTPError as exc:
        report.error_type = "http_error"
        report.error = f"The HTTP request failed: {exc}"
        report.phases.append(
            HttpPhase(
                name="HTTP request",
                status=Status.ERROR,
                detail="request failed",
                error=str(exc),
            )
        )

    report.security_headers = [
        header
        for header in SECURITY_HEADERS
        if header in {key.lower() for key in report.response_headers}
    ]
    report.proxy_hints = [
        header
        for header in PROXY_HINTS
        if header in {key.lower() for key in report.response_headers}
    ]
    return report, _build_result(report)


def _build_result(report: HttpReport) -> ToolResult:
    """Convert an :class:`HttpReport` into the common result envelope."""
    result = ToolResult(tool="http", target=report.url)
    result.data = report.to_dict()

    for phase in report.phases:
        if phase.status is Status.SKIPPED:
            continue
        result.add(
            CheckResult(
                name=phase.name,
                status=phase.status,
                severity=(
                    Severity.OK
                    if phase.status is Status.OK
                    else Severity.ERROR
                    if phase.status is Status.ERROR
                    else Severity.WARNING
                ),
                message=phase.detail or phase.name,
                duration_ms=phase.duration_ms,
                details={"error": phase.error} if phase.error else {},
            )
        )

    if report.status_code is not None:
        status, severity, interpretation = _classify_status(report.status_code)
        result.add(
            CheckResult(
                name="Response status",
                status=status,
                severity=severity,
                message=f"{report.status_code} {report.status_text} - {interpretation}",
                details={
                    "status_code": report.status_code,
                    "status_text": report.status_text,
                    "server": report.server,
                    "body_size": report.body_size,
                    "body_size_human": format_bytes(report.body_size or 0),
                    "content_type": report.response_headers.get("content-type"),
                },
                recommendation=(
                    None
                    if status is Status.OK
                    else (
                        "Check the application log of the target and the WAF or reverse "
                        "proxy rules."
                    )
                ),
            )
        )

    if report.redirect_chain:
        hops = len(report.redirect_chain)
        result.add(
            CheckResult(
                name="Redirect chain",
                status=Status.WARNING if hops >= 3 else Status.OK,
                severity=Severity.WARNING if hops >= 3 else Severity.INFO,
                message=f"{hops} redirect(s): "
                + " -> ".join(f"{hop['status']} {hop['to']}" for hop in report.redirect_chain),
                confidence=Confidence.CONFIRMED,
                details={"chain": report.redirect_chain},
                recommendation=(
                    "Check for a redirect loop between the load balancer and the application."
                    if hops >= 3
                    else None
                ),
            )
        )

    if report.timings.get("ttfb_ms") is not None:
        ttfb = report.timings["ttfb_ms"]
        result.add(
            CheckResult(
                name="Time to first byte",
                status=Status.OK if ttfb < 1000 else Status.WARNING,
                severity=Severity.OK if ttfb < 1000 else Severity.WARNING,
                message=f"{ttfb:.1f} ms",
                details={
                    "ttfb_ms": round(ttfb, 3),
                    "dns_ms": round(report.timings.get("dns_ms", 0.0), 3),
                    "tcp_ms": round(report.timings.get("tcp_ms", 0.0), 3),
                    "tls_ms": round(report.timings.get("tls_ms", 0.0), 3),
                    "total_ms": round(report.timings.get("total_ms", 0.0), 3),
                },
                recommendation=(
                    "Compare the phase timings: a slow DNS or TLS phase points to a different "
                    "cause than a slow application response."
                    if ttfb >= 1000
                    else None
                ),
            )
        )

    if report.error:
        result.add(
            CheckResult(
                name="Request",
                status=Status.ERROR,
                severity=Severity.ERROR,
                message=report.error,
                details={"error_type": report.error_type},
                confidence=Confidence.CONFIRMED,
            )
        )

    result.summary = {
        "status_code": report.status_code,
        "final_url": report.final_url,
        "ttfb_ms": round(report.timings.get("ttfb_ms", 0.0), 3),
        "total_ms": round(report.timings.get("total_ms", 0.0), 3),
        "redirects": len(report.redirect_chain),
        "body_size": report.body_size,
        "tls_version": report.tls_version,
        "server": report.server,
    }
    return result


def normalize_target(url: str) -> str:
    """Return the URL without a trailing slash on the path."""
    parsed = urlparse(validate_url(url))
    path = parsed.path.rstrip("/") or "/"
    return urlunparse(parsed._replace(path=path))

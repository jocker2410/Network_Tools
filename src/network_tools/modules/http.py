#   File:       http.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 12:20:00 by jocker2410

"""HTTP diagnostic tool.

The tool walks through the phases of a web connection and measures each of
them separately, so that a slow or broken connection can be narrowed down to
the layer that causes it:

1. DNS resolution
2. TCP connection
3. TLS handshake
4. HTTP request (including the redirect chain)
5. Response analysis

A direct connection and a connection through a proxy are two separate
measurements. They are never mixed, and the report compares them explicitly,
because the difference between the two paths is what identifies a broken proxy
configuration or a TLS inspection device.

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
from network_tools.core.redaction import redact_headers, redact_text, redact_url
from network_tools.core.utils import format_bytes
from network_tools.core.validation import validate_timeout, validate_url

__all__ = [
    "HttpMeasurement",
    "HttpOptions",
    "HttpPhase",
    "HttpReport",
    "analyze_http",
    "measure_request",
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

#: Suffixes of the httpcore trace events that are used for the timing.
#
# The events are prefixed with the name of the httpcore component that
# emitted them, for example ``connection.connect_tcp.started`` or
# ``http11.receive_response_headers.complete``. The suffix is therefore the
# stable part of the name.
TRACE_CONNECT_TCP_STARTED = "connect_tcp.started"
TRACE_CONNECT_TCP_COMPLETE = "connect_tcp.complete"
TRACE_TLS_STARTED = "start_tls.started"
TRACE_TLS_COMPLETE = "start_tls.complete"
TRACE_RESPONSE_HEADERS_COMPLETE = "receive_response_headers.complete"
TRACE_BODY_STARTED = "receive_response_body.started"
TRACE_BODY_COMPLETE = "receive_response_body.complete"


def _trace_time(timeline: dict[str, float], suffix: str) -> float | None:
    """Return the timestamp of the trace event that ends with ``suffix``."""
    for name, value in timeline.items():
        if name.endswith(suffix):
            return value
    return None


@dataclass(slots=True)
class HttpOptions:
    """Configuration of one HTTP diagnostic run."""

    url: str
    method: str = "GET"
    timeout: float = 10.0
    headers: list[str] = field(default_factory=list)
    proxy: str | None = None
    compare_direct: bool = True
    follow_redirects: bool = True
    max_redirects: int = 10
    verify_tls: bool = True
    body: str | None = None
    body_preview: int = 0
    """Number of characters of the response body that are shown. Zero by default,
    because a response body regularly contains confidential data."""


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
class HttpMeasurement:
    """The result of one HTTP request path.

    A measurement is either direct or proxied. The two are never merged, the
    report keeps them apart and compares them.
    """

    mode: str = "direct"
    phases: list[HttpPhase] = field(default_factory=list)
    timings: dict[str, float] = field(default_factory=dict)
    status_code: int | None = None
    status_text: str = ""
    final_url: str = ""
    request_headers: dict[str, str] = field(default_factory=dict)
    response_headers: dict[str, str] = field(default_factory=dict)
    redirect_chain: list[dict[str, Any]] = field(default_factory=list)
    body_size: int | None = None
    body_preview: str = ""
    server: str | None = None
    tls_version: str | None = None
    tls_cipher: str | None = None
    remote_ip: str | None = None
    error: str | None = None
    error_type: str | None = None
    security_headers: list[str] = field(default_factory=list)
    proxy_hints: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """Return ``True`` when the request produced a usable response."""
        return self.status_code is not None and 200 <= self.status_code < 400

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON serialisable representation."""
        return {
            "mode": self.mode,
            "status_code": self.status_code,
            "status_text": self.status_text,
            "final_url": redact_url(self.final_url),
            "request_headers": redact_headers(self.request_headers),
            "response_headers": redact_headers(self.response_headers),
            "redirect_chain": self.redirect_chain,
            "body_size": self.body_size,
            "body_preview": self.body_preview,
            "server": self.server,
            "tls_version": self.tls_version,
            "tls_cipher": self.tls_cipher,
            "remote_ip": self.remote_ip,
            "error": redact_text(self.error),
            "error_type": self.error_type,
            "security_headers": self.security_headers,
            "proxy_hints": self.proxy_hints,
            "timings": {key: round(value, 3) for key, value in self.timings.items()},
            "phases": [phase.to_dict() for phase in self.phases],
        }


@dataclass(slots=True)
class HttpReport:
    """Result of one HTTP diagnostic run with one or two request paths."""

    url: str = ""
    direct: HttpMeasurement | None = None
    proxied: HttpMeasurement | None = None
    comparison: dict[str, Any] = field(default_factory=dict)

    @property
    def primary(self) -> HttpMeasurement | None:
        """Return the measurement that represents the request.

        The proxied path is the relevant one as soon as a proxy is configured,
        otherwise the direct path.
        """
        return self.proxied or self.direct

    @property
    def status_code(self) -> int | None:
        """Return the status code of the primary measurement."""
        primary = self.primary
        return None if primary is None else primary.status_code

    @property
    def server(self) -> str | None:
        """Return the server header of the primary measurement."""
        primary = self.primary
        return None if primary is None else primary.server

    @property
    def error(self) -> str | None:
        """Return the error of the primary measurement."""
        primary = self.primary
        return None if primary is None else primary.error

    @property
    def error_type(self) -> str | None:
        """Return the error type of the primary measurement."""
        primary = self.primary
        return None if primary is None else primary.error_type

    @property
    def tls_version(self) -> str | None:
        """Return the negotiated TLS version of the primary measurement."""
        primary = self.primary
        return None if primary is None else primary.tls_version

    @property
    def redirect_chain(self) -> list[dict[str, Any]]:
        """Return the redirect chain of the primary measurement."""
        primary = self.primary
        return [] if primary is None else primary.redirect_chain

    @property
    def body_size(self) -> int | None:
        """Return the size of the response body of the primary measurement."""
        primary = self.primary
        return None if primary is None else primary.body_size

    @property
    def body_preview(self) -> str:
        """Return the response body preview of the primary measurement."""
        primary = self.primary
        return "" if primary is None else primary.body_preview

    @property
    def remote_ip(self) -> str | None:
        """Return the resolved address of the primary measurement."""
        primary = self.primary
        return None if primary is None else primary.remote_ip

    @property
    def timings(self) -> dict[str, float]:
        """Return the timings of the primary measurement."""
        primary = self.primary
        return {} if primary is None else primary.timings

    @property
    def phases(self) -> list[HttpPhase]:
        """Return the phases of the primary measurement."""
        primary = self.primary
        return [] if primary is None else primary.phases

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON serialisable representation."""
        return {
            "url": redact_url(self.url),
            "direct": None if self.direct is None else self.direct.to_dict(),
            "proxied": None if self.proxied is None else self.proxied.to_dict(),
            "comparison": self.comparison,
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


def _phase_dns(url: str, measurement: HttpMeasurement) -> None:
    """Resolve the hostname and measure the resolver time."""
    host = urlparse(url).hostname or ""
    port = urlparse(url).port or (443 if urlparse(url).scheme == "https" else 80)
    started = time.perf_counter()
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        measurement.phases.append(
            HttpPhase(
                name="DNS resolution",
                status=Status.ERROR,
                detail=f"{host} could not be resolved",
                error=f"{exc.strerror or exc}",
            )
        )
        measurement.error_type = "dns_error"
        measurement.error = f"Name resolution for '{host}' failed: {exc.strerror or exc}"
        return
    elapsed = (time.perf_counter() - started) * 1000
    addresses = sorted({str(info[4][0]) for info in infos})
    measurement.remote_ip = addresses[0] if addresses else None
    measurement.timings["dns_ms"] = elapsed
    measurement.phases.append(
        HttpPhase(
            name="DNS resolution",
            status=Status.OK,
            duration_ms=elapsed,
            detail=f"{host} -> {', '.join(addresses)}",
        )
    )


def _phase_tls(url: str, measurement: HttpMeasurement, timeout: float) -> None:
    """Perform a TLS handshake and measure its duration.

    The handshake is only performed when the request itself failed without a
    status code. In the normal case the negotiated protocol and cipher are
    taken from the trace of the real request, so that the reported values
    belong to the connection that actually carried the traffic.
    """
    if urlparse(url).scheme != "https":
        measurement.phases.append(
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
            measurement.tls_version = tls_socket.version()
            measurement.tls_cipher = cipher[0] if cipher else None
            measurement.timings.setdefault("tls_ms", elapsed)
            measurement.phases.append(
                HttpPhase(
                    name="TLS handshake",
                    status=Status.OK,
                    duration_ms=elapsed,
                    detail=f"{measurement.tls_version} / {measurement.tls_cipher}",
                )
            )
    except ssl.SSLError as exc:
        measurement.phases.append(
            HttpPhase(
                name="TLS handshake",
                status=Status.ERROR,
                detail="TLS negotiation failed",
                error=str(exc),
            )
        )
        measurement.error_type = "tls_error"
        measurement.error = f"TLS handshake failed: {exc}"
    except (TimeoutError, OSError) as exc:
        measurement.phases.append(
            HttpPhase(
                name="TLS handshake",
                status=Status.ERROR,
                detail="TLS handshake failed",
                error=str(exc),
            )
        )
        measurement.error_type = "tls_error"
        measurement.error = f"TLS handshake failed: {exc}"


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


def _timings_from_timeline(
    timeline: dict[str, float], request_start: float, total_ms: float
) -> dict[str, float]:
    """Derive the timing metrics from the httpcore trace timeline.

    The metrics are defined as follows:

    ``dns_pool_ms``
        Name resolution and connection pool overhead, the time between the
        start of the request and the start of the TCP connect.
    ``tcp_ms``
        Time of the TCP handshake.
    ``tls_ms``
        Time of the TLS handshake.
    ``ttfb_ms``
        Time to first byte, the time between the start of the request and the
        complete receipt of the response headers.
    ``server_ms``
        Time that the application needed, the time to first byte without the
        connection setup.
    ``download_ms``
        Time that the transfer of the response body took.
    ``overhead_ms``
        Time that the request needed besides the phases above, for example
        the validation of the certificate chain and the closing of the
        connection.
    ``total_ms``
        Total duration of the request.

    All values are measured over the same connection, they therefore add up
    to the total duration without counting a phase twice.
    """
    timings: dict[str, float] = {}

    tcp_started = _trace_time(timeline, TRACE_CONNECT_TCP_STARTED)
    tcp_complete = _trace_time(timeline, TRACE_CONNECT_TCP_COMPLETE)
    if tcp_started is not None and tcp_complete is not None:
        timings["tcp_ms"] = (tcp_complete - tcp_started) * 1000
        timings["dns_pool_ms"] = max(0.0, (tcp_started - request_start) * 1000)

    tls_started = _trace_time(timeline, TRACE_TLS_STARTED)
    tls_complete = _trace_time(timeline, TRACE_TLS_COMPLETE)
    if tls_started is not None and tls_complete is not None:
        timings["tls_ms"] = (tls_complete - tls_started) * 1000

    headers_complete = _trace_time(timeline, TRACE_RESPONSE_HEADERS_COMPLETE)
    body_started = _trace_time(timeline, TRACE_BODY_STARTED)
    if headers_complete is not None:
        timings["ttfb_ms"] = max(0.0, (headers_complete - request_start) * 1000)
    elif body_started is not None:
        timings["ttfb_ms"] = max(0.0, (body_started - request_start) * 1000)

    body_complete = _trace_time(timeline, TRACE_BODY_COMPLETE)
    if body_started is not None and body_complete is not None:
        timings["download_ms"] = max(0.0, (body_complete - body_started) * 1000)

    timings["total_ms"] = total_ms
    setup = sum(timings.get(key, 0.0) for key in ("dns_pool_ms", "tcp_ms", "tls_ms"))
    if "ttfb_ms" in timings:
        timings["server_ms"] = max(0.0, timings["ttfb_ms"] - setup)
    if "ttfb_ms" in timings:
        overhead = total_ms - timings["ttfb_ms"] - timings.get("download_ms", 0.0)
        timings["overhead_ms"] = max(0.0, overhead)
    return timings


def measure_request(
    url: str,
    method: str = "GET",
    timeout: float = 10.0,
    headers: dict[str, str] | None = None,
    proxy: str | None = None,
    follow_redirects: bool = True,
    max_redirects: int = 10,
    verify_tls: bool = True,
    body: str | None = None,
    body_preview: int = 0,
    mode: str = "direct",
) -> HttpMeasurement:
    """Perform one HTTP request and return the measured result.

    The measurement is independent of any other request path, so that a direct
    and a proxied measurement never influence each other.
    """
    measurement = HttpMeasurement(mode=mode)
    request_headers = {"User-Agent": DEFAULT_USER_AGENT, **(headers or {})}
    measurement.request_headers = dict(request_headers)

    _phase_dns(url, measurement)
    if measurement.error_type == "dns_error":
        return measurement

    try:
        import httpx
    except ImportError:  # pragma: no cover - httpx is a hard dependency
        measurement.error = "httpx is not installed, the HTTP request was not executed."
        measurement.error_type = "missing_dependency"
        return measurement

    timeline: dict[str, float] = {}

    def on_event(name: str, info: dict[str, Any]) -> None:
        """Record the timestamps of the httpcore trace events.

        The callback is a normal function, httpcore rejects an asynchronous
        callback in its synchronous interface.
        """
        if isinstance(name, str):
            timeline[name] = time.perf_counter()

    client_kwargs: dict[str, Any] = {
        "timeout": timeout,
        "follow_redirects": follow_redirects,
        "max_redirects": max_redirects,
        "verify": verify_tls,
        "http2": False,
    }
    if proxy:
        client_kwargs["proxy"] = proxy

    # The client is created before the measurement starts. Its construction
    # loads the certificate trust store, which is a one time cost of the
    # process and not a part of the request.
    client = httpx.Client(**client_kwargs)

    started = time.perf_counter()
    request_start = started
    try:
        with client:
            request = client.build_request(
                method.upper(),
                url,
                headers=request_headers,
                content=body.encode("utf-8") if body else None,
                extensions={"trace": on_event},
            )
            request_start = time.perf_counter()
            response = client.send(request, stream=True)
            measurement.status_code = response.status_code
            measurement.status_text = response.reason_phrase
            measurement.final_url = str(response.url)
            measurement.response_headers = dict(response.headers.items())
            measurement.server = response.headers.get("server")
            for redirect in response.history:
                measurement.redirect_chain.append(
                    {
                        "status": redirect.status_code,
                        "from": str(redirect.url),
                        "to": redirect.headers.get("location", ""),
                    }
                )
            payload = response.read()
            response.close()
            _read_tls_details(response, measurement)
    except httpx.TooManyRedirects as exc:
        measurement.error_type = "too_many_redirects"
        measurement.error = f"Redirect loop detected: {exc}"
        measurement.phases.append(
            HttpPhase(
                name="HTTP request",
                status=Status.ERROR,
                detail="too many redirects",
                error=str(exc),
            )
        )
        return measurement
    except httpx.ConnectError as exc:
        measurement.error_type = "connection_error"
        measurement.error = f"Connection failed: {exc}"
        measurement.phases.append(
            HttpPhase(
                name="HTTP request",
                status=Status.ERROR,
                detail="connection failed",
                error=str(exc),
            )
        )
        return measurement
    except httpx.TimeoutException as exc:
        measurement.error_type = "timeout"
        measurement.error = f"The request timed out after {timeout:g}s: {exc}"
        measurement.phases.append(
            HttpPhase(
                name="HTTP request",
                status=Status.ERROR,
                detail="request timed out",
                error=str(exc),
            )
        )
        return measurement
    except httpx.HTTPError as exc:
        measurement.error_type = "http_error"
        measurement.error = f"The HTTP request failed: {exc}"
        measurement.phases.append(
            HttpPhase(
                name="HTTP request",
                status=Status.ERROR,
                detail="request failed",
                error=str(exc),
            )
        )
        return measurement

    total_ms = (time.perf_counter() - started) * 1000
    measurement.timings.update(_timings_from_timeline(timeline, request_start, total_ms))
    measurement.body_size = len(payload)
    if body_preview > 0:
        measurement.body_preview = payload[:body_preview].decode("utf-8", errors="replace")

    header_names = {key.lower() for key in measurement.response_headers}
    measurement.security_headers = [header for header in SECURITY_HEADERS if header in header_names]
    measurement.proxy_hints = [header for header in PROXY_HINTS if header in header_names]

    _append_transport_phases(measurement)
    measurement.phases.append(
        HttpPhase(
            name="HTTP request",
            status=Status.OK,
            duration_ms=measurement.timings.get("ttfb_ms"),
            detail=(
                f"{method.upper()} {redact_url(measurement.final_url)} -> {response.status_code}"
            ),
        )
    )
    return measurement


def _read_tls_details(response: Any, measurement: HttpMeasurement) -> None:
    """Read the negotiated TLS version and cipher from the connection."""
    stream = response.extensions.get("network_stream")
    if stream is None:
        return
    getter = getattr(stream, "get_extra_info", None)
    if getter is None:
        return
    ssl_object = getter("ssl_object")
    if ssl_object is None:
        return
    measurement.tls_version = ssl_object.version()
    cipher = ssl_object.cipher()
    measurement.tls_cipher = cipher[0] if cipher else None


def _append_transport_phases(measurement: HttpMeasurement) -> None:
    """Add the transport phases that were derived from the trace."""
    tcp_ms = measurement.timings.get("tcp_ms")
    if tcp_ms is not None:
        measurement.phases.append(
            HttpPhase(
                name="TCP connection",
                status=Status.OK,
                duration_ms=tcp_ms,
                detail=f"connected in {tcp_ms:.1f} ms",
            )
        )
    tls_ms = measurement.timings.get("tls_ms")
    if tls_ms is not None:
        measurement.phases.append(
            HttpPhase(
                name="TLS handshake",
                status=Status.OK,
                duration_ms=tls_ms,
                detail=f"{measurement.tls_version or 'TLS'} / {measurement.tls_cipher or '-'} "
                f"in {tls_ms:.1f} ms",
            )
        )


def _compare_measurements(
    direct: HttpMeasurement | None, proxied: HttpMeasurement | None
) -> dict[str, Any]:
    """Compare the direct and the proxied measurement."""
    if direct is None or proxied is None:
        return {
            "status_differs": None,
            "latency_delta_ms": None,
            "server_differs": None,
            "same_server": None,
            "via_present": None,
            "note": "A direct and a proxied measurement are required for a comparison.",
        }
    comparison: dict[str, Any] = {
        "status_differs": direct.status_code != proxied.status_code,
        "server_differs": direct.server != proxied.server,
        "same_server": direct.server == proxied.server,
        "via_present": bool(proxied.proxy_hints),
    }
    direct_total = direct.timings.get("total_ms")
    proxied_total = proxied.timings.get("total_ms")
    if direct_total is not None and proxied_total is not None:
        comparison["latency_delta_ms"] = round(proxied_total - direct_total, 3)
    else:
        comparison["latency_delta_ms"] = None
    return comparison


def analyze_http(options: HttpOptions) -> tuple[HttpReport, ToolResult]:
    """Run the full HTTP diagnostic and return the report and the result.

    A direct and a proxied measurement are performed separately when a proxy
    is configured, and the report compares both paths.
    """
    url = validate_url(options.url)
    timeout = validate_timeout(options.timeout)
    custom_headers = _parse_headers(options.headers)
    report = HttpReport(url=url)

    if options.proxy:
        report.proxied = measure_request(
            url,
            method=options.method,
            timeout=timeout,
            headers=custom_headers,
            proxy=options.proxy,
            follow_redirects=options.follow_redirects,
            max_redirects=options.max_redirects,
            verify_tls=options.verify_tls,
            body=options.body,
            body_preview=options.body_preview,
            mode="proxied",
        )
        if options.compare_direct:
            report.direct = measure_request(
                url,
                method=options.method,
                timeout=timeout,
                headers=custom_headers,
                proxy=None,
                follow_redirects=options.follow_redirects,
                max_redirects=options.max_redirects,
                verify_tls=options.verify_tls,
                body=options.body,
                body_preview=options.body_preview,
                mode="direct",
            )
    else:
        report.direct = measure_request(
            url,
            method=options.method,
            timeout=timeout,
            headers=custom_headers,
            proxy=None,
            follow_redirects=options.follow_redirects,
            max_redirects=options.max_redirects,
            verify_tls=options.verify_tls,
            body=options.body,
            body_preview=options.body_preview,
            mode="direct",
        )

    report.comparison = _compare_measurements(report.direct, report.proxied)

    for measurement in (report.direct, report.proxied):
        if measurement is None:
            continue
        if measurement.status_code is None:
            # The request itself failed, the TLS layer is inspected separately
            # so that the cause becomes visible.
            _phase_tls(url, measurement, timeout)

    return report, _build_result(report)


def _build_result(report: HttpReport) -> ToolResult:
    """Convert an :class:`HttpReport` into the common result envelope."""
    result = ToolResult(tool="http", target=report.url)
    result.data = report.to_dict()

    for measurement in (report.direct, report.proxied):
        if measurement is None:
            continue
        prefix = "" if measurement.mode == "direct" else f"{measurement.mode} "
        for phase in measurement.phases:
            if phase.status is Status.SKIPPED:
                continue
            result.add(
                CheckResult(
                    name=f"{prefix}{phase.name}",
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

        if measurement.status_code is not None:
            status, severity, interpretation = _classify_status(measurement.status_code)
            result.add(
                CheckResult(
                    name=f"{prefix}Response status",
                    status=status,
                    severity=severity,
                    message=(
                        f"{measurement.status_code} {measurement.status_text} - {interpretation}"
                    ),
                    details={
                        "mode": measurement.mode,
                        "status_code": measurement.status_code,
                        "status_text": measurement.status_text,
                        "server": measurement.server,
                        "body_size": measurement.body_size,
                        "body_size_human": format_bytes(measurement.body_size or 0),
                        "content_type": measurement.response_headers.get("content-type"),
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

        if measurement.redirect_chain:
            hops = len(measurement.redirect_chain)
            result.add(
                CheckResult(
                    name=f"{prefix}Redirect chain",
                    status=Status.WARNING if hops >= 3 else Status.OK,
                    severity=Severity.WARNING if hops >= 3 else Severity.INFO,
                    message=f"{hops} redirect(s): "
                    + " -> ".join(
                        f"{hop['status']} {hop['to']}" for hop in measurement.redirect_chain
                    ),
                    confidence=Confidence.CONFIRMED,
                    details={"chain": measurement.redirect_chain},
                    recommendation=(
                        "Check for a redirect loop between the load balancer and the application."
                        if hops >= 3
                        else None
                    ),
                )
            )

        ttfb = measurement.timings.get("ttfb_ms")
        if ttfb is not None:
            result.add(
                CheckResult(
                    name=f"{prefix}Time to first byte",
                    status=Status.OK if ttfb < 1000 else Status.WARNING,
                    severity=Severity.OK if ttfb < 1000 else Severity.WARNING,
                    message=f"{ttfb:.1f} ms",
                    details={
                        "mode": measurement.mode,
                        "ttfb_ms": round(ttfb, 3),
                        "dns_ms": round(measurement.timings.get("dns_ms", 0.0), 3),
                        "dns_pool_ms": round(measurement.timings.get("dns_pool_ms", 0.0), 3),
                        "tcp_ms": round(measurement.timings.get("tcp_ms", 0.0), 3),
                        "tls_ms": round(measurement.timings.get("tls_ms", 0.0), 3),
                        "server_ms": round(measurement.timings.get("server_ms", 0.0), 3),
                        "download_ms": round(measurement.timings.get("download_ms", 0.0), 3),
                        "total_ms": round(measurement.timings.get("total_ms", 0.0), 3),
                    },
                    recommendation=(
                        "Compare the phase timings: a slow DNS or TLS phase points to a "
                        "different cause than a slow application response."
                        if ttfb >= 1000
                        else None
                    ),
                )
            )

        if measurement.error:
            result.add(
                CheckResult(
                    name=f"{prefix}Request",
                    status=Status.ERROR,
                    severity=Severity.ERROR,
                    message=measurement.error,
                    details={"mode": measurement.mode, "error_type": measurement.error_type},
                    confidence=Confidence.CONFIRMED,
                )
            )

    if report.direct is not None and report.proxied is not None:
        comparison = report.comparison
        differs = bool(comparison.get("status_differs"))
        result.add(
            CheckResult(
                name="Direct versus proxied",
                status=Status.WARNING if differs else Status.OK,
                severity=Severity.WARNING if differs else Severity.OK,
                message=(
                    "The direct and the proxied request return different status codes "
                    f"({report.direct.status_code} versus {report.proxied.status_code})."
                    if differs
                    else "The direct and the proxied request behave identically."
                ),
                confidence=Confidence.CONFIRMED,
                details=comparison,
                recommendation=(
                    "Compare the response headers of both paths and check the proxy "
                    "policy for the target."
                    if differs
                    else None
                ),
            )
        )

    primary = report.primary
    result.summary = {
        "status_code": None if primary is None else primary.status_code,
        "final_url": "" if primary is None else redact_url(primary.final_url),
        "direct_measured": report.direct is not None,
        "proxied_measured": report.proxied is not None,
        "ttfb_ms": None if primary is None else primary.timings.get("ttfb_ms"),
        "total_ms": None if primary is None else primary.timings.get("total_ms"),
        "redirects": 0 if primary is None else len(primary.redirect_chain),
        "body_size": None if primary is None else primary.body_size,
        "tls_version": None if primary is None else primary.tls_version,
        "server": None if primary is None else primary.server,
    }
    return result


def normalize_target(url: str) -> str:
    """Return the URL without a trailing slash on the path."""
    parsed = urlparse(validate_url(url))
    path = parsed.path.rstrip("/") or "/"
    return urlunparse(parsed._replace(path=path))

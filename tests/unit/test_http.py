#   File:       test_http.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 18:20:00 by jocker2410

"""Tests for the HTTP diagnostic tool."""

from __future__ import annotations

import http.server
import socket
import ssl
import threading

import httpx
import pytest

from network_tools.core.exceptions import ValidationError
from network_tools.core.models import Status
from network_tools.modules import http as http_module
from network_tools.modules.http import (
    HttpMeasurement,
    HttpOptions,
    HttpReport,
    _classify_status,
    _phase_tls,
    _read_tls_details,
    _timings_from_timeline,
    analyze_http,
    measure_request,
    normalize_target,
)


def _fake_client(handler):
    """Return an httpx.Client replacement that answers with the handler."""

    class FakeClient:
        """A client that never touches the network."""

        def __init__(self, **kwargs: object) -> None:
            self.kwargs = kwargs
            self.extensions: dict = {}

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc_info: object) -> bool:
            return False

        def build_request(
            self,
            method: str,
            url: str,
            headers: dict | None = None,
            content: bytes | None = None,
            extensions: dict | None = None,
        ) -> FakeClient:
            self.extensions = extensions or {}
            return self

        def send(self, request: object, stream: bool = False) -> httpx.Response:
            callback = self.extensions.get("trace")
            if callback is not None:
                callback("httpcore.connect_tcp.started", {})
                callback("httpcore.connect_tcp.complete", {})
                # A trace event with a name that is not a string is ignored.
                callback(42, {})
            return handler(self.kwargs)

    return FakeClient


def _raiser(error: Exception):
    """Return a handler that always fails."""

    def _handler(kwargs: dict) -> httpx.Response:
        raise error

    return _handler


def _response(
    status_code: int = 200,
    body: str = "ok",
    headers: dict | None = None,
    history: list | None = None,
    url: str = "http://127.0.0.1/test",
) -> httpx.Response:
    """Return a synthetic httpx response."""
    response = httpx.Response(
        status_code,
        text=body,
        headers=headers or {},
        request=httpx.Request("GET", url),
    )
    response.history = list(history or [])
    return response


@pytest.fixture
def error_server() -> str:
    """Run a local HTTP server that answers every request with 404."""
    status = 404

    class Handler(http.server.BaseHTTPRequestHandler):
        """A handler that reports a missing document."""

        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:
            body = b"missing"
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Server", "nettools-error-server")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            """Suppress the default request logging."""

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = int(probe.getsockname()[1])

    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_http_diagnosis_against_a_local_server(http_server: str) -> None:
    report, result = analyze_http(HttpOptions(url=http_server, timeout=5))
    assert report.status_code == 200
    assert report.body_size and report.body_size > 0
    assert report.remote_ip == "127.0.0.1"
    assert result.summary["status_code"] == 200
    assert result.ok


def test_http_diagnosis_measures_every_phase(http_server: str) -> None:
    report, _ = analyze_http(HttpOptions(url=http_server, timeout=5))
    phases = [phase.name for phase in report.phases]
    assert "DNS resolution" in phases
    assert "TCP connection" in phases
    assert "HTTP request" in phases


def test_http_diagnosis_reports_the_timing_metrics(http_server: str) -> None:
    report, _ = analyze_http(HttpOptions(url=http_server, timeout=5))
    timings = report.timings
    assert "dns_ms" in timings
    assert "total_ms" in timings
    assert timings["total_ms"] >= 0
    # The phase timings are measured over the same connection, they therefore
    # never add up to more than the total duration.
    setup = sum(timings.get(key, 0.0) for key in ("dns_pool_ms", "tcp_ms", "tls_ms"))
    assert setup <= timings["total_ms"] + 1


def test_http_diagnosis_against_a_tls_server(tls_server: str) -> None:
    report, _ = analyze_http(HttpOptions(url=tls_server, timeout=5, verify_tls=False))
    assert report.status_code == 200
    assert report.tls_version is not None


def test_http_diagnosis_reports_an_unknown_host() -> None:
    report, result = analyze_http(HttpOptions(url="http://host.invalid/", timeout=3))
    assert report.error_type == "dns_error"
    assert not result.ok


def test_http_diagnosis_reports_a_refused_port() -> None:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = int(probe.getsockname()[1])

    report, result = analyze_http(HttpOptions(url=f"http://127.0.0.1:{port}/", timeout=5))
    assert report.status_code is None
    assert report.error
    assert not result.ok


def test_http_diagnosis_rejects_an_invalid_url() -> None:
    with pytest.raises(ValidationError):
        analyze_http(HttpOptions(url="ftp://example.com", timeout=3))


def test_the_response_body_is_not_previewed_by_default(http_server: str) -> None:
    """A response body regularly contains confidential data."""
    report, _ = analyze_http(HttpOptions(url=http_server, timeout=5))
    assert report.body_preview == ""
    assert report.body_size and report.body_size > 0


def test_the_response_body_preview_can_be_enabled_explicitly(http_server: str) -> None:
    report, _ = analyze_http(HttpOptions(url=http_server, timeout=5, body_preview=16))
    assert report.body_preview
    assert len(report.body_preview) <= 16


def test_measure_request_returns_a_single_measurement(http_server: str) -> None:
    measurement = measure_request(http_server, timeout=5, mode="direct")
    assert measurement.mode == "direct"
    assert measurement.status_code == 200
    assert measurement.ok


def test_the_direct_and_the_proxied_measurement_stay_separate(
    http_server: str,
) -> None:
    """A proxy measurement must not overwrite the direct measurement."""
    report, _ = analyze_http(
        HttpOptions(
            url=http_server,
            timeout=5,
            proxy="http://127.0.0.1:1",
            compare_direct=True,
        )
    )
    assert report.direct is not None
    assert report.proxied is not None
    assert report.direct.mode == "direct"
    assert report.proxied.mode == "proxied"
    assert report.direct.status_code == 200
    assert report.proxied.status_code is None
    assert report.proxied.error
    # The primary measurement is the proxied one, the direct one stays intact.
    assert report.status_code is None
    assert report.direct.status_code == 200


def test_the_proxy_comparison_is_reported(http_server: str) -> None:
    report, result = analyze_http(
        HttpOptions(url=http_server, timeout=5, proxy="http://127.0.0.1:1")
    )
    assert "status_differs" in report.comparison
    comparison = [check for check in result.checks if check.name == "Direct versus proxied"]
    assert comparison
    assert comparison[0].status.value == "warning"


def test_measure_request_reports_a_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        httpx,
        "Client",
        _fake_client(_raiser(httpx.TimeoutException("the request timed out"))),
    )
    measurement = measure_request("http://127.0.0.1:1/", timeout=1)
    assert measurement.error_type == "timeout"
    assert measurement.status_code is None
    assert "timed out" in measurement.error
    assert measurement.phases[-1].name == "HTTP request"
    assert measurement.phases[-1].status is Status.ERROR


def test_measure_request_reports_a_redirect_loop(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        httpx,
        "Client",
        _fake_client(_raiser(httpx.TooManyRedirects("too many redirects"))),
    )
    measurement = measure_request("http://127.0.0.1:1/", timeout=1)
    assert measurement.error_type == "too_many_redirects"
    assert "Redirect loop" in measurement.error
    assert measurement.phases[-1].detail == "too many redirects"


def test_measure_request_reports_a_connection_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        httpx,
        "Client",
        _fake_client(_raiser(httpx.ConnectError("the connection was refused"))),
    )
    measurement = measure_request("http://127.0.0.1:1/", timeout=1)
    assert measurement.error_type == "connection_error"
    assert "Connection failed" in measurement.error


def test_measure_request_reports_a_generic_http_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        httpx,
        "Client",
        _fake_client(_raiser(httpx.HTTPError("the request failed"))),
    )
    measurement = measure_request("http://127.0.0.1:1/", timeout=1)
    assert measurement.error_type == "http_error"
    assert "The HTTP request failed" in measurement.error


def test_measure_request_reports_the_response(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        httpx,
        "Client",
        _fake_client(lambda kwargs: _response(503, "down", {"Server": "test"})),
    )
    measurement = measure_request("http://127.0.0.1:1/", timeout=1)
    assert measurement.status_code == 503
    assert measurement.status_text == "Service Unavailable"
    assert measurement.server == "test"
    assert measurement.body_size == 4
    assert measurement.final_url == "http://127.0.0.1/test"
    assert measurement.timings["total_ms"] >= 0


def test_measure_request_records_the_redirect_chain(monkeypatch: pytest.MonkeyPatch) -> None:
    redirect = _response(302, headers={"Location": "http://127.0.0.1/next"})
    monkeypatch.setattr(
        httpx,
        "Client",
        _fake_client(lambda kwargs: _response(200, "ok", history=[redirect])),
    )
    measurement = measure_request("http://127.0.0.1:1/", timeout=1)
    assert len(measurement.redirect_chain) == 1
    assert measurement.redirect_chain[0]["status"] == 302
    assert measurement.redirect_chain[0]["to"] == "http://127.0.0.1/next"


def test_measure_request_collects_the_security_headers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        httpx,
        "Client",
        _fake_client(
            lambda kwargs: _response(
                200,
                "ok",
                {"Strict-Transport-Security": "max-age=1", "X-Frame-Options": "DENY", "Via": "p"},
            )
        ),
    )
    measurement = measure_request("http://127.0.0.1:1/", timeout=1)
    assert measurement.security_headers == ["strict-transport-security", "x-frame-options"]
    assert measurement.proxy_hints == ["via"]


def test_the_body_preview_is_off_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        httpx,
        "Client",
        _fake_client(lambda kwargs: _response(200, "a secret document")),
    )
    measurement = measure_request("http://127.0.0.1:1/", timeout=1)
    assert measurement.body_preview == ""
    assert measurement.body_size == 17


def test_the_body_preview_can_be_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        httpx,
        "Client",
        _fake_client(lambda kwargs: _response(200, "a secret document")),
    )
    measurement = measure_request("http://127.0.0.1:1/", timeout=1, body_preview=8)
    assert measurement.body_preview == "a secret"


def test_the_tls_details_are_read_from_the_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    class SslObject:
        def version(self) -> str:
            return "TLSv1.3"

        def cipher(self) -> tuple:
            return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

    class Stream:
        def get_extra_info(self, name: str) -> SslObject:
            return SslObject()

    response = _response(200, "ok")
    response.extensions = {"network_stream": Stream()}
    monkeypatch.setattr(
        httpx,
        "Client",
        _fake_client(lambda kwargs: response),
    )
    measurement = measure_request("https://127.0.0.1:1/", timeout=1)
    assert measurement.tls_version == "TLSv1.3"
    assert measurement.tls_cipher == "TLS_AES_256_GCM_SHA384"


def test_the_tls_details_are_skipped_without_a_stream() -> None:
    measurement = HttpMeasurement()
    _read_tls_details(_response(200, "ok"), measurement)
    assert measurement.tls_version is None
    assert measurement.tls_cipher is None


def test_the_tls_details_are_skipped_without_an_ssl_object() -> None:
    class Stream:
        def get_extra_info(self, name: str) -> None:
            return None

    response = _response(200, "ok")
    response.extensions = {"network_stream": Stream()}
    measurement = HttpMeasurement()
    _read_tls_details(response, measurement)
    assert measurement.tls_version is None


def test_the_tls_details_are_skipped_without_a_stream_reader() -> None:
    class Stream:
        """A stream without the extra information interface."""

    response = _response(200, "ok")
    response.extensions = {"network_stream": Stream()}
    measurement = HttpMeasurement()
    _read_tls_details(response, measurement)
    assert measurement.tls_version is None


def test_the_tls_phase_is_skipped_for_plain_http() -> None:
    measurement = HttpMeasurement()
    _phase_tls("http://127.0.0.1/", measurement, 1)
    assert measurement.phases[-1].name == "TLS handshake"
    assert measurement.phases[-1].status is Status.SKIPPED


def test_the_tls_phase_reports_a_tls_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(address: tuple, timeout: float | None = None) -> object:
        raise ssl.SSLError("the handshake failed")

    monkeypatch.setattr(socket, "create_connection", _boom)
    measurement = HttpMeasurement()
    _phase_tls("https://127.0.0.1:1/", measurement, 1)
    assert measurement.error_type == "tls_error"
    assert "TLS handshake failed" in measurement.error
    assert measurement.phases[-1].status is Status.ERROR


def test_the_tls_phase_reports_a_socket_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(address: tuple, timeout: float | None = None) -> object:
        raise OSError("the connection was refused")

    monkeypatch.setattr(socket, "create_connection", _boom)
    measurement = HttpMeasurement()
    _phase_tls("https://127.0.0.1:1/", measurement, 1)
    assert measurement.error_type == "tls_error"
    assert measurement.phases[-1].detail == "TLS handshake failed"


def test_the_tls_phase_measures_a_successful_handshake(
    monkeypatch: pytest.MonkeyPatch,
    tls_server: str,
) -> None:
    measurement = HttpMeasurement()
    _phase_tls(tls_server, measurement, 5)
    assert measurement.phases[-1].status is Status.OK
    assert measurement.tls_version is not None
    assert measurement.timings["tls_ms"] >= 0


@pytest.mark.parametrize(
    ("code", "status"),
    [
        (200, Status.OK),
        (301, Status.WARNING),
        (404, Status.ERROR),
        (503, Status.ERROR),
        (600, Status.WARNING),
    ],
)
def test_the_status_code_is_classified(code: int, status: Status) -> None:
    result, severity, interpretation = _classify_status(code)
    assert result is status
    assert severity
    assert interpretation


def test_a_missing_status_code_is_an_error() -> None:
    result, _severity, interpretation = _classify_status(None)
    assert result is Status.ERROR
    assert "No HTTP response" in interpretation


def test_the_timings_are_derived_from_the_trace() -> None:
    timeline = {
        "httpcore.connect_tcp.started": 1.0,
        "httpcore.connect_tcp.complete": 1.02,
        "httpcore.start_tls.started": 1.02,
        "httpcore.start_tls.complete": 1.05,
        "httpcore.http11.receive_response_headers.complete": 1.10,
        "httpcore.http11.receive_response_body.started": 1.10,
        "httpcore.http11.receive_response_body.complete": 1.20,
    }
    timings = _timings_from_timeline(timeline, 0.99, 25.0)
    assert timings["tcp_ms"] == pytest.approx(20.0)
    assert timings["dns_pool_ms"] == pytest.approx(10.0)
    assert timings["tls_ms"] == pytest.approx(30.0)
    assert timings["ttfb_ms"] == pytest.approx(110.0)
    assert timings["download_ms"] == pytest.approx(100.0)
    assert timings["total_ms"] == 25.0
    assert timings["server_ms"] >= 0
    assert timings["overhead_ms"] >= 0


def test_the_timings_fall_back_to_the_body_start() -> None:
    timeline = {"httpcore.http11.receive_response_body.started": 1.0}
    timings = _timings_from_timeline(timeline, 0.5, 10.0)
    assert "tcp_ms" not in timings
    assert "dns_pool_ms" not in timings
    assert timings["ttfb_ms"] == pytest.approx(500.0)
    assert "download_ms" not in timings
    assert timings["total_ms"] == 10.0


def test_the_timings_survive_an_empty_trace() -> None:
    timings = _timings_from_timeline({}, 1.0, 5.0)
    assert timings == {"total_ms": 5.0}


def test_the_http_diagnosis_reports_a_server_error(error_server: str) -> None:
    report, result = analyze_http(HttpOptions(url=error_server, timeout=5))
    assert report.status_code == 404
    assert report.error is None
    checks = [check for check in result.checks if check.name == "Response status"]
    assert checks
    assert checks[0].status is Status.ERROR
    assert checks[0].recommendation


def test_a_malformed_custom_header_is_rejected() -> None:
    with pytest.raises(ValidationError):
        analyze_http(HttpOptions(url="http://127.0.0.1:1/", headers=["broken"]))


def test_the_custom_headers_are_sent(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        httpx,
        "Client",
        _fake_client(lambda kwargs: _response(200, "ok")),
    )
    report, _ = analyze_http(
        HttpOptions(url="http://127.0.0.1:1/", headers=["X-Test: value"], timeout=1)
    )
    assert report.direct is not None
    assert report.direct.request_headers["X-Test"] == "value"


def test_the_comparison_reports_an_identical_behaviour(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        httpx,
        "Client",
        _fake_client(lambda kwargs: _response(200, "ok", {"Server": "test"})),
    )
    report, result = analyze_http(
        HttpOptions(url="http://127.0.0.1:1/", timeout=1, proxy="http://127.0.0.1:9")
    )
    assert report.comparison["status_differs"] is False
    assert report.comparison["same_server"] is True
    assert report.comparison["latency_delta_ms"] is not None
    checks = [check for check in result.checks if check.name == "Direct versus proxied"]
    assert checks
    assert checks[0].status is Status.OK


def test_the_comparison_reports_a_failing_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    def _handler(kwargs: dict) -> httpx.Response:
        if kwargs.get("proxy"):
            raise httpx.ConnectError("the proxy is down")
        return _response(200, "ok")

    monkeypatch.setattr(httpx, "Client", _fake_client(_handler))
    report, result = analyze_http(
        HttpOptions(url="http://127.0.0.1:1/", timeout=1, proxy="http://127.0.0.1:9")
    )
    assert report.direct is not None
    assert report.proxied is not None
    assert report.direct.status_code == 200
    assert report.proxied.status_code is None
    assert report.comparison["status_differs"] is True
    checks = [check for check in result.checks if check.name == "Direct versus proxied"]
    assert checks
    assert checks[0].status is Status.WARNING
    assert checks[0].recommendation


def test_the_direct_measurement_can_be_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        httpx,
        "Client",
        _fake_client(lambda kwargs: _response(200, "ok")),
    )
    report, result = analyze_http(
        HttpOptions(
            url="http://127.0.0.1:1/",
            timeout=1,
            proxy="http://127.0.0.1:9",
            compare_direct=False,
        )
    )
    assert report.direct is None
    assert report.proxied is not None
    assert report.comparison["status_differs"] is None
    assert report.comparison["note"]
    assert not [check for check in result.checks if check.name == "Direct versus proxied"]


def test_the_target_is_normalised() -> None:
    assert normalize_target("http://127.0.0.1:8080/path/") == "http://127.0.0.1:8080/path"
    assert normalize_target("http://127.0.0.1:8080/") == "http://127.0.0.1:8080/"


def test_a_report_without_a_measurement_has_empty_values() -> None:
    report = HttpReport(url="http://127.0.0.1/")
    assert report.primary is None
    assert report.status_code is None
    assert report.server is None
    assert report.error is None
    assert report.error_type is None
    assert report.tls_version is None
    assert report.redirect_chain == []
    assert report.body_size is None
    assert report.body_preview == ""
    assert report.remote_ip is None
    assert report.timings == {}
    assert report.phases == []


def test_the_transport_phases_are_added_without_a_tcp_phase() -> None:
    measurement = HttpMeasurement()
    measurement.timings["tls_ms"] = 12.5
    http_module._append_transport_phases(measurement)
    assert [phase.name for phase in measurement.phases] == ["TLS handshake"]
    assert measurement.phases[0].duration_ms == 12.5


def test_the_result_reports_the_redirect_chain(monkeypatch: pytest.MonkeyPatch) -> None:
    redirect = _response(302, headers={"Location": "http://127.0.0.1/next"})
    monkeypatch.setattr(
        httpx,
        "Client",
        _fake_client(lambda kwargs: _response(200, "ok", history=[redirect])),
    )
    report, result = analyze_http(HttpOptions(url="http://127.0.0.1:1/", timeout=1))
    assert report.redirect_chain
    checks = [check for check in result.checks if check.name == "Redirect chain"]
    assert checks
    assert checks[0].status is Status.OK
    assert "1 redirect" in checks[0].message

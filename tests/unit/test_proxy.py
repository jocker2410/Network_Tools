#   File:       test_proxy.py
#   Created by: jocker2410
#   Created:    2026/12/15 18:20:00 by jocker2410
#   Updated:    2026/12/15 18:20:00 by jocker2410

"""Tests for the enterprise proxy diagnostic.

The module measures a target with ``httpx``. Every test in this file replaces
the HTTP client with a deterministic fake, so no request ever leaves the
machine and no name is ever resolved.

The fake records the arguments of the client construction (the proxy, the
headers, the timeout and the TLS verification) and the arguments of every
request, and it answers with prepared responses or prepared exceptions.
"""

from __future__ import annotations

import datetime
import socket
import ssl
import sys
from typing import Any

import httpx
import pytest

from network_tools.core.exceptions import ToolUnavailableError, ValidationError
from network_tools.core.models import Status
from network_tools.modules import proxy as proxy_module
from network_tools.modules.proxy import (
    USER_AGENT,
    ProxyObservation,
    ProxyReport,
    analyze_proxy,
    build_result,
    mask_url,
)

#: The target that the tests measure.
TARGET_URL = "https://service.example.com/index.html"

#: The password that must never appear in a report.
SECRET = "sup3rs3cret"


class FakeHTTP:
    """A recorder that replaces the HTTP client of the module."""

    def __init__(self) -> None:
        """Create an empty recorder."""
        self.outcomes: list[Any] = []
        self.requests: list[dict[str, Any]] = []
        self.clients: list[dict[str, Any]] = []

    def queue_response(self, response: httpx.Response) -> None:
        """Answer the next request with the given response."""
        self.outcomes.append(response)

    def queue_error(self, error: BaseException) -> None:
        """Answer the next request with the given exception."""
        self.outcomes.append(error)

    @property
    def last_client(self) -> dict[str, Any]:
        """Return the options of the last client that was created."""
        return self.clients[-1]


class FakeClient:
    """A fake ``httpx.Client`` that answers from a prepared queue."""

    def __init__(self, recorder: FakeHTTP, options: dict[str, Any]) -> None:
        """Store the recorder and the options of the client."""
        self._recorder = recorder
        self.options = options

    def __enter__(self) -> FakeClient:
        """Return the client itself, like the real context manager does."""
        return self

    def __exit__(self, *arguments: Any) -> bool:
        """Close the fake client without doing anything."""
        return False

    def request(self, method: str, url: str) -> httpx.Response:
        """Record the request and return the prepared answer."""
        self._recorder.requests.append({"method": method, "url": url})
        outcome = self._recorder.outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


@pytest.fixture
def fake_http(monkeypatch: pytest.MonkeyPatch) -> FakeHTTP:
    """Replace the HTTP client of the module with the fake client."""
    recorder = FakeHTTP()

    def factory(**options: Any) -> FakeClient:
        recorder.clients.append(dict(options))
        return FakeClient(recorder, options)

    monkeypatch.setattr(proxy_module.httpx, "Client", factory)
    return recorder


def _certificate(common_name: str, organisation: str) -> bytes:
    """Return a self signed certificate in DER format."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, organisation),
        ]
    )
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return certificate.public_bytes(serialization.Encoding.DER)


class FakeSSLObject:
    """A fake ``ssl.SSLSocket`` that reports a fixed TLS state."""

    def __init__(
        self,
        version: str = "TLSv1.3",
        der: bytes = b"",
        certificate: dict[str, Any] | None = None,
    ) -> None:
        """Store the values that the fake reports."""
        self._version = version
        self._der = der
        self._certificate = certificate if certificate is not None else {}

    def version(self) -> str:
        """Return the negotiated TLS version."""
        return self._version

    def getpeercert(self, binary_form: bool = False) -> Any:
        """Return the peer certificate in DER or in dictionary form."""
        if binary_form:
            return self._der
        return self._certificate


class FakeNetworkStream:
    """A fake transport stream that carries a TLS state and an address."""

    def __init__(
        self,
        ssl_object: FakeSSLObject | None = None,
        server_addr: Any = None,
    ) -> None:
        """Store the values that the fake reports."""
        self._ssl_object = ssl_object
        self._server_addr = server_addr

    def get_extra_info(self, name: str) -> Any:
        """Return the requested transport information."""
        if name == "ssl_object":
            return self._ssl_object
        if name == "server_addr":
            return self._server_addr
        return None


def _response(
    status_code: int = 200,
    headers: dict[str, str] | None = None,
    ssl_object: FakeSSLObject | None = None,
    server_addr: Any = None,
) -> httpx.Response:
    """Return a response that carries an optional TLS state."""
    extensions: dict[str, Any] = {}
    if ssl_object is not None or server_addr is not None:
        extensions["network_stream"] = FakeNetworkStream(ssl_object, server_addr)
    return httpx.Response(status_code, headers=headers or {}, extensions=extensions)


# ----------------------------------------------------------------------
# the credential masking
# ----------------------------------------------------------------------
def test_mask_url_replaces_the_password() -> None:
    """The password of a URL is replaced by a placeholder."""
    masked = mask_url(f"http://user:{SECRET}@proxy.corp:3128")
    assert masked == "http://user:***@proxy.corp:3128"
    assert SECRET not in masked


def test_mask_url_keeps_a_url_without_credentials() -> None:
    """A URL without credentials is not modified."""
    assert mask_url("http://proxy.corp:3128") == "http://proxy.corp:3128"


def test_mask_url_keeps_a_user_without_a_password() -> None:
    """A user name alone is not a secret and stays visible."""
    assert mask_url("http://user@proxy.corp:3128") == "http://user@proxy.corp:3128"


def test_mask_url_keeps_the_path() -> None:
    """The path of the URL is not part of the credential."""
    masked = mask_url(f"https://user:{SECRET}@host.example.com/path")
    assert masked == "https://user:***@host.example.com/path"


# ----------------------------------------------------------------------
# the input validation
# ----------------------------------------------------------------------
def test_an_invalid_url_is_rejected() -> None:
    """Only http and https are supported."""
    with pytest.raises(ValidationError):
        analyze_proxy("ftp://example.com/file")


def test_an_unsupported_method_is_rejected() -> None:
    """Only the documented HTTP methods are accepted."""
    with pytest.raises(ValidationError):
        analyze_proxy(TARGET_URL, method="TRACE")


def test_a_malformed_header_is_rejected() -> None:
    """A header has to use the 'Name: value' format."""
    with pytest.raises(ValidationError):
        analyze_proxy(TARGET_URL, headers=["broken-header"])


def test_a_header_without_a_name_is_rejected() -> None:
    """A header without a name is refused."""
    with pytest.raises(ValidationError):
        analyze_proxy(TARGET_URL, headers=[": value"])


def test_an_empty_proxy_is_rejected() -> None:
    """An empty proxy URL is a configuration mistake."""
    with pytest.raises(ValidationError):
        analyze_proxy(TARGET_URL, proxy="   ")


def test_an_unsupported_proxy_scheme_is_rejected() -> None:
    """A proxy that speaks an unknown protocol is refused."""
    with pytest.raises(ValidationError):
        analyze_proxy(TARGET_URL, proxy="ftp://proxy.corp:3128")


def test_a_proxy_without_a_host_is_rejected() -> None:
    """A proxy URL without a host cannot be used."""
    with pytest.raises(ValidationError):
        analyze_proxy(TARGET_URL, proxy="http://")


def test_a_socks_proxy_without_the_optional_dependency_is_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Without the socksio package the SOCKS support is not available."""
    # A module entry of None makes the import fail, independently of whether
    # the optional package happens to be installed on the machine.
    monkeypatch.setitem(sys.modules, "socksio", None)
    with pytest.raises(ToolUnavailableError):
        analyze_proxy(TARGET_URL, proxy="socks5://127.0.0.1:9050")


# ----------------------------------------------------------------------
# the direct measurement
# ----------------------------------------------------------------------
def test_the_direct_measurement_uses_a_client_without_a_proxy(
    fake_http: FakeHTTP,
) -> None:
    """The direct path never carries a proxy setting."""
    fake_http.queue_response(_response(200, {"server": "nginx"}))
    report, result = analyze_proxy(TARGET_URL)
    assert "proxy" not in fake_http.last_client
    assert report.direct is not None
    assert report.direct.mode == "direct"
    assert report.direct.ok
    assert report.proxied is None
    assert result.summary["direct_ok"] is True
    assert result.summary["proxy_ok"] is None


def test_the_direct_measurement_sends_the_user_agent_and_the_timeout(
    fake_http: FakeHTTP,
) -> None:
    """Every request uses the custom user agent and an explicit timeout."""
    fake_http.queue_response(_response(200))
    analyze_proxy(TARGET_URL, timeout=7)
    headers = fake_http.last_client["headers"]
    assert headers["User-Agent"] == USER_AGENT
    assert fake_http.last_client["timeout"] == httpx.Timeout(7)


def test_a_custom_header_is_added_to_the_user_agent(fake_http: FakeHTTP) -> None:
    """A custom header does not replace the user agent."""
    fake_http.queue_response(_response(200))
    analyze_proxy(TARGET_URL, headers=["X-Trace: abc"])
    headers = fake_http.last_client["headers"]
    assert headers["X-Trace"] == "abc"
    assert headers["User-Agent"] == USER_AGENT


def test_the_method_is_forwarded_to_the_client(fake_http: FakeHTTP) -> None:
    """The requested method is used for the measurement."""
    fake_http.queue_response(_response(200))
    analyze_proxy(TARGET_URL, method="head")
    assert fake_http.requests[0]["method"] == "HEAD"


def test_the_tls_verification_can_be_disabled(fake_http: FakeHTTP) -> None:
    """The insecure mode is visible in the client options."""
    fake_http.queue_response(_response(200))
    analyze_proxy(TARGET_URL, verify_tls=False)
    assert fake_http.last_client["verify"] is False


def test_the_environment_is_never_used(fake_http: FakeHTTP) -> None:
    """The measurement ignores the proxy variables of the environment."""
    fake_http.queue_response(_response(200))
    analyze_proxy(TARGET_URL)
    assert fake_http.last_client["trust_env"] is False


def test_the_redirects_are_not_followed(fake_http: FakeHTTP) -> None:
    """A redirect is reported instead of being followed silently."""
    fake_http.queue_response(_response(200))
    analyze_proxy(TARGET_URL)
    assert fake_http.last_client["follow_redirects"] is False


# ----------------------------------------------------------------------
# the proxied measurement
# ----------------------------------------------------------------------
def test_the_proxied_measurement_uses_the_proxy(fake_http: FakeHTTP) -> None:
    """The proxied path carries the proxy URL in the client options."""
    fake_http.queue_response(_response(200))
    fake_http.queue_response(_response(200))
    report, result = analyze_proxy(TARGET_URL, proxy="http://proxy.corp:3128")
    assert fake_http.last_client["proxy"] == "http://proxy.corp:3128"
    assert report.proxied is not None
    assert report.proxied.mode == "proxied"
    assert result.summary["proxy_ok"] is True


def test_a_proxy_without_a_scheme_is_normalised(fake_http: FakeHTTP) -> None:
    """A proxy without a scheme is used as an HTTP proxy."""
    fake_http.queue_response(_response(200))
    fake_http.queue_response(_response(200))
    analyze_proxy(TARGET_URL, proxy="proxy.corp:3128")
    assert fake_http.last_client["proxy"] == "http://proxy.corp:3128"


def test_the_proxied_measurement_can_run_without_the_direct_one(
    fake_http: FakeHTTP,
) -> None:
    """Without the direct comparison only the proxy is measured."""
    fake_http.queue_response(_response(200))
    report, result = analyze_proxy(
        TARGET_URL,
        proxy="http://proxy.corp:3128",
        compare_direct=False,
    )
    assert report.direct is None
    assert report.proxied is not None
    assert len(fake_http.clients) == 1
    skipped = next(check for check in result.checks if check.name == "Direct connection")
    assert skipped.status == Status.SKIPPED
    assert skipped.message == "The measurement was not requested."


def test_without_a_proxy_only_the_direct_path_is_measured(fake_http: FakeHTTP) -> None:
    """Without a proxy there is no second client at all."""
    fake_http.queue_response(_response(200))
    report, _result = analyze_proxy(TARGET_URL)
    assert len(fake_http.clients) == 1
    assert report.proxied is None
    assert report.comparison["summary"].startswith("A direct and a proxied measurement")


# ----------------------------------------------------------------------
# the comparison of the two paths
# ----------------------------------------------------------------------
def test_the_comparison_reports_the_latency_difference() -> None:
    """The latency delta of the two paths is part of the comparison."""
    direct = ProxyObservation(mode="direct", status_code=200, elapsed_ms=10.0)
    proxied = ProxyObservation(mode="proxied", status_code=200, elapsed_ms=42.5)
    comparison = proxy_module._build_comparison(direct, proxied)
    assert comparison["latency_delta_ms"] == 32.5
    assert comparison["status_differs"] is False
    assert "the proxy adds +32 ms" in comparison["summary"]


def test_the_comparison_reports_a_different_status() -> None:
    """A different status code of the two paths is reported."""
    direct = ProxyObservation(mode="direct", status_code=200, elapsed_ms=10.0)
    proxied = ProxyObservation(mode="proxied", status_code=403, elapsed_ms=10.0)
    comparison = proxy_module._build_comparison(direct, proxied)
    assert comparison["status_differs"] is True
    assert "the status differs" in comparison["summary"]


def test_the_comparison_reports_the_same_server() -> None:
    """Two paths that answer with the same server header are equal."""
    direct = ProxyObservation(mode="direct", status_code=200, server="nginx")
    proxied = ProxyObservation(mode="proxied", status_code=200, server="nginx")
    comparison = proxy_module._build_comparison(direct, proxied)
    assert comparison["same_server"] is True


def test_the_comparison_reports_a_different_server() -> None:
    """A different server header is part of the summary."""
    direct = ProxyObservation(mode="direct", status_code=200, server="nginx")
    proxied = ProxyObservation(mode="proxied", status_code=200, server="squid")
    comparison = proxy_module._build_comparison(direct, proxied)
    assert comparison["same_server"] is False
    assert "the server header differs" in comparison["summary"]


def test_the_comparison_detects_a_different_issuer() -> None:
    """A proxy that re-issues the certificate is a TLS interception."""
    direct = ProxyObservation(mode="direct", status_code=200, issuer="CN=service")
    proxied = ProxyObservation(mode="proxied", status_code=200, issuer="CN=inspection-ca")
    comparison = proxy_module._build_comparison(direct, proxied)
    assert comparison["issuer_differs"] is True
    assert comparison["mitm_suspected"] is True
    assert "the certificate issuer differs" in comparison["summary"]


def test_the_comparison_reports_the_same_issuer() -> None:
    """Two paths with the same issuer are no interception."""
    direct = ProxyObservation(mode="direct", status_code=200, issuer="CN=service")
    proxied = ProxyObservation(mode="proxied", status_code=200, issuer="CN=service")
    comparison = proxy_module._build_comparison(direct, proxied)
    assert comparison["issuer_differs"] is False
    assert comparison["mitm_suspected"] is False
    assert "the same certificate issuer" in comparison["summary"]


def test_the_comparison_reports_a_different_tls_version() -> None:
    """A different TLS version of the two paths is reported."""
    direct = ProxyObservation(mode="direct", status_code=200, tls_version="TLSv1.3")
    proxied = ProxyObservation(mode="proxied", status_code=200, tls_version="TLSv1.2")
    comparison = proxy_module._build_comparison(direct, proxied)
    assert comparison["tls_version_differs"] is True
    assert "the TLS version differs" in comparison["summary"]


def test_the_comparison_of_identical_paths_is_neutral() -> None:
    """Two identical paths produce a neutral summary."""
    direct = ProxyObservation(mode="direct", status_code=200, elapsed_ms=5.0)
    proxied = ProxyObservation(mode="proxied", status_code=200, elapsed_ms=5.0)
    comparison = proxy_module._build_comparison(direct, proxied)
    assert comparison["summary"] == "the proxy adds +0 ms."


def test_the_comparison_needs_both_paths() -> None:
    """A single measurement is not enough for a comparison."""
    comparison = proxy_module._build_comparison(ProxyObservation(mode="direct"), None)
    assert comparison["summary"].startswith("A direct and a proxied measurement")
    assert comparison["mitm_suspected"] is False


def test_the_comparison_notices_the_via_header() -> None:
    """A proxy that adds a via header is visible in the comparison."""
    proxied = ProxyObservation(mode="proxied", status_code=200, via="1.1 squid")
    comparison = proxy_module._build_comparison(ProxyObservation(mode="direct"), proxied)
    assert comparison["via_present"] is True


# ----------------------------------------------------------------------
# the TLS details of a measurement
# ----------------------------------------------------------------------
def test_the_measurement_reports_the_tls_version_and_the_issuer(
    fake_http: FakeHTTP,
) -> None:
    """The negotiated TLS version and the issuer come from the connection."""
    der = _certificate("service.example.com", "Example Inc")
    fake_http.queue_response(
        _response(
            200,
            {"server": "nginx"},
            ssl_object=FakeSSLObject(version="TLSv1.3", der=der),
            server_addr=("203.0.113.5", 443),
        )
    )
    report, _result = analyze_proxy(TARGET_URL)
    direct = report.direct
    assert direct is not None
    assert direct.tls_version == "TLSv1.3"
    assert direct.issuer is not None
    assert "Example Inc" in direct.issuer
    assert direct.remote_ip == "203.0.113.5"


def test_the_measurement_falls_back_to_the_certificate_dictionary(
    fake_http: FakeHTTP,
) -> None:
    """A peer certificate without DER form is read as a dictionary."""
    certificate = {"issuer": ((("commonName", "inspection-ca"),),)}
    fake_http.queue_response(
        _response(
            200,
            {"server": "squid"},
            ssl_object=FakeSSLObject(version="TLSv1.2", certificate=certificate),
        )
    )
    report, _result = analyze_proxy(TARGET_URL)
    direct = report.direct
    assert direct is not None
    assert direct.issuer == "commonName=inspection-ca"


def test_a_connection_without_tls_has_no_tls_details(fake_http: FakeHTTP) -> None:
    """A plain HTTP connection reports no TLS version and no issuer."""
    fake_http.queue_response(_response(200, {"server": "nginx"}))
    report, _result = analyze_proxy("http://service.example.com/")
    direct = report.direct
    assert direct is not None
    assert direct.tls_version is None
    assert direct.issuer is None
    assert direct.remote_ip is None


def test_a_peer_certificate_without_an_issuer_has_no_issuer(fake_http: FakeHTTP) -> None:
    """A certificate that carries no issuer field reports no issuer."""
    fake_http.queue_response(
        _response(
            200,
            {"server": "nginx"},
            ssl_object=FakeSSLObject(version="TLSv1.3", certificate={}),
        )
    )
    report, _result = analyze_proxy(TARGET_URL)
    direct = report.direct
    assert direct is not None
    assert direct.tls_version == "TLSv1.3"
    assert direct.issuer is None


# ----------------------------------------------------------------------
# the classification of the error paths
# ----------------------------------------------------------------------
def test_a_dns_error_is_classified(fake_http: FakeHTTP) -> None:
    """A name that cannot be resolved is a DNS error."""
    error = httpx.ConnectError("connection failed")
    error.__cause__ = socket.gaierror(-2, "Name or service not known")
    fake_http.queue_error(error)
    report, result = analyze_proxy(TARGET_URL)
    direct = report.direct
    assert direct is not None
    assert direct.error_type == "dns_error"
    assert not direct.ok
    assert not result.ok
    check = next(check for check in result.checks if check.name == "Direct connection")
    assert check.status == Status.ERROR
    assert check.recommendation


def test_a_refused_connection_is_classified(fake_http: FakeHTTP) -> None:
    """A peer that refuses the connection is reported as such."""
    fake_http.queue_error(ConnectionRefusedError("connection refused"))
    report, _result = analyze_proxy(TARGET_URL)
    direct = report.direct
    assert direct is not None
    assert direct.error_type == "connection_refused"


def test_a_timeout_is_classified(fake_http: FakeHTTP) -> None:
    """A request that exceeds the timeout is reported as a timeout."""
    fake_http.queue_error(httpx.ConnectTimeout("timed out"))
    report, _result = analyze_proxy(TARGET_URL)
    direct = report.direct
    assert direct is not None
    assert direct.error_type == "timeout"


def test_a_tls_error_is_classified(fake_http: FakeHTTP) -> None:
    """A certificate that cannot be validated is a TLS error."""
    fake_http.queue_error(ssl.SSLCertVerificationError(1, "self signed certificate"))
    report, _result = analyze_proxy(TARGET_URL)
    direct = report.direct
    assert direct is not None
    assert direct.error_type == "tls_error"


def test_a_proxy_that_demands_credentials_is_classified(fake_http: FakeHTTP) -> None:
    """A proxy that answers with 407 is an authentication problem."""
    fake_http.queue_response(_response(200))
    fake_http.queue_error(httpx.ProxyError("407 Proxy Authentication Required"))
    report, _result = analyze_proxy(TARGET_URL, proxy="http://proxy.corp:3128")
    proxied = report.proxied
    assert proxied is not None
    assert proxied.error_type == "proxy_auth_required"


def test_a_proxy_that_rejects_the_request_is_classified(fake_http: FakeHTTP) -> None:
    """A proxy that fails the request is a proxy error."""
    fake_http.queue_response(_response(200))
    fake_http.queue_error(httpx.ProxyError("the proxy refused the connection"))
    report, _result = analyze_proxy(TARGET_URL, proxy="http://proxy.corp:3128")
    proxied = report.proxied
    assert proxied is not None
    assert proxied.error_type == "proxy_error"


def test_a_407_answer_is_classified(fake_http: FakeHTTP) -> None:
    """A 407 answer of the proxy is an authentication problem."""
    fake_http.queue_response(_response(200))
    fake_http.queue_response(_response(407, {"server": "squid"}))
    report, _result = analyze_proxy(TARGET_URL, proxy="http://proxy.corp:3128")
    proxied = report.proxied
    assert proxied is not None
    assert not proxied.ok
    assert proxied.error_type == "proxy_auth_required"


def test_an_http_error_status_is_classified(fake_http: FakeHTTP) -> None:
    """An error status of the server is an HTTP error."""
    fake_http.queue_response(_response(503, {"server": "nginx"}))
    report, _result = analyze_proxy(TARGET_URL)
    direct = report.direct
    assert direct is not None
    assert not direct.ok
    assert direct.error_type == "http_error"
    assert "503" in (direct.error or "")


def test_a_connection_error_is_classified(fake_http: FakeHTTP) -> None:
    """A transport error that has no more specific cause is reported."""
    fake_http.queue_error(httpx.ConnectError("connection failed"))
    report, _result = analyze_proxy(TARGET_URL)
    direct = report.direct
    assert direct is not None
    assert direct.error_type == "connection_error"


def test_an_unknown_error_is_classified(fake_http: FakeHTTP) -> None:
    """An exception without a known cause is an unknown error."""
    fake_http.queue_error(RuntimeError("something went wrong"))
    report, _result = analyze_proxy(TARGET_URL)
    direct = report.direct
    assert direct is not None
    assert direct.error_type == "unknown_error"


def test_a_generic_tls_error_is_classified(fake_http: FakeHTTP) -> None:
    """A handshake that fails without a certificate problem is a TLS error."""
    fake_http.queue_error(ssl.SSLError("the handshake failed"))
    report, _result = analyze_proxy(TARGET_URL)
    direct = report.direct
    assert direct is not None
    assert direct.error_type == "tls_error"


def test_a_redirect_loop_is_classified(fake_http: FakeHTTP) -> None:
    """A server that redirects endlessly is reported."""
    fake_http.queue_error(httpx.TooManyRedirects("too many redirects"))
    report, _result = analyze_proxy(TARGET_URL)
    direct = report.direct
    assert direct is not None
    assert direct.error_type == "too_many_redirects"


def test_an_unsupported_protocol_is_classified(fake_http: FakeHTTP) -> None:
    """A protocol that the client cannot speak is reported."""
    fake_http.queue_error(httpx.UnsupportedProtocol("the protocol is not supported"))
    report, _result = analyze_proxy(TARGET_URL)
    direct = report.direct
    assert direct is not None
    assert direct.error_type == "unsupported_protocol"


def test_an_invalid_url_is_classified(fake_http: FakeHTTP) -> None:
    """A URL that the client cannot parse is reported."""
    fake_http.queue_error(httpx.InvalidURL("the URL is invalid"))
    report, _result = analyze_proxy(TARGET_URL)
    direct = report.direct
    assert direct is not None
    assert direct.error_type == "invalid_url"


def test_a_builtin_timeout_is_classified(fake_http: FakeHTTP) -> None:
    """A timeout that is not an httpx exception is still a timeout."""
    fake_http.queue_error(TimeoutError("the socket timed out"))
    report, _result = analyze_proxy(TARGET_URL)
    direct = report.direct
    assert direct is not None
    assert direct.error_type == "timeout"


def test_a_transport_error_is_classified(fake_http: FakeHTTP) -> None:
    """A transport error without a more specific cause is a connection error."""
    fake_http.queue_error(httpx.ReadError("the connection was reset"))
    report, _result = analyze_proxy(TARGET_URL)
    direct = report.direct
    assert direct is not None
    assert direct.error_type == "connection_error"


def test_a_connection_without_a_tls_object_has_no_tls_details(
    fake_http: FakeHTTP,
) -> None:
    """A transport stream without a TLS object reports no TLS details."""
    fake_http.queue_response(_response(200, {"server": "nginx"}, server_addr=("203.0.113.5", 80)))
    report, _result = analyze_proxy("http://service.example.com/")
    direct = report.direct
    assert direct is not None
    assert direct.tls_version is None
    assert direct.issuer is None
    assert direct.remote_ip == "203.0.113.5"


def test_the_errors_are_collected_in_the_report(fake_http: FakeHTTP) -> None:
    """Every failed measurement is listed in the report."""
    fake_http.queue_error(httpx.ConnectError("connection failed"))
    fake_http.queue_response(_response(200))
    report, result = analyze_proxy(TARGET_URL, proxy="http://proxy.corp:3128")
    assert report.errors
    assert report.errors[0].startswith("direct: ")
    assert result.summary["error_count"] == 1


# ----------------------------------------------------------------------
# the credentials in the report
# ----------------------------------------------------------------------
def test_the_proxy_password_is_masked_in_the_report(fake_http: FakeHTTP) -> None:
    """The password of the proxy never reaches the report."""
    fake_http.queue_response(_response(200))
    fake_http.queue_response(_response(200))
    report, _result = analyze_proxy(
        TARGET_URL,
        proxy=f"http://user:{SECRET}@proxy.corp:3128",
    )
    assert report.proxy == "http://user:***@proxy.corp:3128"
    assert SECRET not in report.to_dict()["proxy"]


def test_the_proxy_password_is_masked_in_the_message(fake_http: FakeHTTP) -> None:
    """A credential inside an error message is masked in the exported result."""
    fake_http.queue_response(_response(200))
    fake_http.queue_error(httpx.ProxyError(f"the proxy http://user:{SECRET}@proxy.corp failed"))
    report, result = analyze_proxy(TARGET_URL, proxy=f"http://user:{SECRET}@proxy.corp:3128")
    assert report.errors
    document = result.to_dict()
    assert SECRET not in str(document)


def test_the_target_url_is_masked_in_the_report(fake_http: FakeHTTP) -> None:
    """A password inside the target URL is masked as well."""
    fake_http.queue_response(_response(200))
    report, _result = analyze_proxy(f"https://user:{SECRET}@service.example.com/index.html")
    assert report.url == "https://user:***@service.example.com/index.html"
    assert report.direct is not None
    assert report.direct.url == "https://user:***@service.example.com/index.html"


# ----------------------------------------------------------------------
# the NO_PROXY configuration
# ----------------------------------------------------------------------
def test_a_host_in_no_proxy_is_flagged_when_a_proxy_is_used(
    monkeypatch: pytest.MonkeyPatch,
    fake_http: FakeHTTP,
) -> None:
    """A host that is excluded from the proxy must not be proxied."""
    monkeypatch.setattr(proxy_module, "proxy_bypass_environment", lambda host: True)
    monkeypatch.setattr(proxy_module, "proxy_bypass", lambda host: True)
    fake_http.queue_response(_response(200))
    fake_http.queue_response(_response(200))
    report, result = analyze_proxy(TARGET_URL, proxy="http://proxy.corp:3128")
    assert report.no_proxy_match is True
    assert "NO_PROXY" in report.no_proxy_note
    check = next(check for check in result.checks if check.name == "NO_PROXY configuration")
    assert check.status == Status.WARNING
    assert check.recommendation


def test_a_host_in_no_proxy_without_a_proxy_is_expected(
    monkeypatch: pytest.MonkeyPatch,
    fake_http: FakeHTTP,
) -> None:
    """A host that is excluded from the proxy is reached directly."""
    monkeypatch.setattr(proxy_module, "proxy_bypass_environment", lambda host: True)
    monkeypatch.setattr(proxy_module, "proxy_bypass", lambda host: True)
    fake_http.queue_response(_response(200))
    report, result = analyze_proxy(TARGET_URL)
    assert report.no_proxy_match is True
    assert "the direct connection is the expected path" in report.no_proxy_note
    check = next(check for check in result.checks if check.name == "NO_PROXY configuration")
    assert check.status == Status.OK


def test_a_host_outside_of_no_proxy_with_a_proxy_is_expected(
    monkeypatch: pytest.MonkeyPatch,
    fake_http: FakeHTTP,
) -> None:
    """A host that is not excluded may be routed through the proxy."""
    monkeypatch.setattr(proxy_module, "proxy_bypass_environment", lambda host: False)
    monkeypatch.setattr(proxy_module, "proxy_bypass", lambda host: False)
    fake_http.queue_response(_response(200))
    fake_http.queue_response(_response(200))
    report, result = analyze_proxy(TARGET_URL, proxy="http://proxy.corp:3128")
    assert report.no_proxy_match is False
    assert "consistent with the environment configuration" in report.no_proxy_note
    check = next(check for check in result.checks if check.name == "NO_PROXY configuration")
    assert check.status == Status.OK


def test_a_host_outside_of_no_proxy_without_a_proxy_is_flagged(
    monkeypatch: pytest.MonkeyPatch,
    fake_http: FakeHTTP,
) -> None:
    """A direct measurement of an excluded host contradicts the environment."""
    monkeypatch.setattr(proxy_module, "proxy_bypass_environment", lambda host: False)
    monkeypatch.setattr(proxy_module, "proxy_bypass", lambda host: False)
    fake_http.queue_response(_response(200))
    report, result = analyze_proxy(TARGET_URL)
    assert report.no_proxy_match is False
    check = next(check for check in result.checks if check.name == "NO_PROXY configuration")
    assert check.status == Status.WARNING


def test_a_disagreement_of_the_system_settings_is_reported(
    monkeypatch: pytest.MonkeyPatch,
    fake_http: FakeHTTP,
) -> None:
    """A difference between the system settings and NO_PROXY is mentioned."""
    monkeypatch.setattr(proxy_module, "proxy_bypass_environment", lambda host: False)
    monkeypatch.setattr(proxy_module, "proxy_bypass", lambda host: True)
    fake_http.queue_response(_response(200))
    report, _result = analyze_proxy(TARGET_URL)
    assert "operating system proxy settings disagree" in report.no_proxy_note


# ----------------------------------------------------------------------
# the result envelope
# ----------------------------------------------------------------------
def test_the_result_warns_about_a_suspected_interception() -> None:
    """A different certificate issuer turns the comparison into a warning."""
    report = ProxyReport(
        url=TARGET_URL,
        direct=ProxyObservation(mode="direct", status_code=200, issuer="CN=service"),
        proxied=ProxyObservation(mode="proxied", status_code=200, issuer="CN=inspection"),
        comparison=proxy_module._build_comparison(
            ProxyObservation(mode="direct", status_code=200, issuer="CN=service"),
            ProxyObservation(mode="proxied", status_code=200, issuer="CN=inspection"),
        ),
    )
    result = build_result(report)
    comparison = next(check for check in result.checks if check.name == "Proxy comparison")
    assert comparison.status == Status.WARNING
    assert comparison.confidence.value == "likely"
    assert comparison.recommendation
    assert result.summary["mitm_suspected"] is True
    assert not result.ok


def test_the_result_is_ok_without_an_interception() -> None:
    """A clean comparison produces no failed check."""
    report = ProxyReport(
        url=TARGET_URL,
        direct=ProxyObservation(mode="direct", ok=True, status_code=200, elapsed_ms=1.0),
        proxied=ProxyObservation(mode="proxied", ok=True, status_code=200, elapsed_ms=1.0),
        comparison=proxy_module._build_comparison(
            ProxyObservation(mode="direct", ok=True, status_code=200, elapsed_ms=1.0),
            ProxyObservation(mode="proxied", ok=True, status_code=200, elapsed_ms=1.0),
        ),
    )
    result = build_result(report)
    assert result.ok
    assert result.summary["mitm_suspected"] is False


def test_the_result_reports_a_missing_comparison() -> None:
    """A report without a comparison still produces a valid result."""
    result = build_result(ProxyReport(url=TARGET_URL))
    comparison = next(check for check in result.checks if check.name == "Proxy comparison")
    assert comparison.message == "No comparison was possible."


def test_the_observation_check_of_a_failed_measurement_has_a_recommendation() -> None:
    """A failed measurement carries the recommendation of its error type."""
    report = ProxyReport(
        url=TARGET_URL,
        direct=ProxyObservation(
            mode="direct",
            ok=False,
            error_type="dns_error",
            error="The name could not be resolved",
        ),
    )
    result = build_result(report)
    direct = next(check for check in result.checks if check.name == "Direct connection")
    assert direct.status == Status.ERROR
    assert direct.recommendation == proxy_module.ERROR_RECOMMENDATIONS["dns_error"]


def test_the_observation_check_of_a_successful_measurement() -> None:
    """A successful measurement is reported with its latency."""
    report = ProxyReport(
        url=TARGET_URL,
        direct=ProxyObservation(mode="direct", ok=True, status_code=200, elapsed_ms=12.0),
    )
    result = build_result(report)
    direct = next(check for check in result.checks if check.name == "Direct connection")
    assert direct.status == Status.OK
    assert "HTTP 200" in direct.message

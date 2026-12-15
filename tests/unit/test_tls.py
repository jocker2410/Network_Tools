#   File:       test_tls.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Tests for the TLS analyzer helpers."""

from __future__ import annotations

import datetime

import pytest

from network_tools.modules.tls import _dns_name_matches, match_hostname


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

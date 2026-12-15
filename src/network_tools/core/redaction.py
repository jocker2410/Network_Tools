#   File:       redaction.py
#   Created by: jocker2410
#   Created:    2026/12/15 12:20:00 by jocker2410
#   Updated:    2026/12/15 12:20:00 by jocker2410

"""Central redaction of confidential information.

A diagnostic tool regularly handles material that must not leave the
environment: authorization headers, session cookies, API tokens, proxy
credentials and URL parameters that carry a secret. None of that belongs in a
log file, in a terminal scrollback or in an exported report.

The functions in this module are the single place where such material is
masked. They are applied at three choke points:

* the terminal renderer, so that nothing is printed in clear text,
* the logging handlers, so that no log file contains a credential,
* the export layer, so that no report contains a credential.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

__all__ = [
    "REDACTED",
    "SENSITIVE_HEADERS",
    "SENSITIVE_URL_PARAMETERS",
    "mask",
    "redact_headers",
    "redact_mapping",
    "redact_text",
    "redact_url",
    "redact_value",
]

REDACTED = "***"

#: Header names whose value is never shown.
SENSITIVE_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "apikey",
        "x-auth-token",
        "x-access-token",
        "x-session-id",
        "x-csrf-token",
        "x-xsrf-token",
        "authentication",
    }
)

#: URL query parameters whose value is never shown.
SENSITIVE_URL_PARAMETERS: frozenset[str] = frozenset(
    {
        "access_token",
        "api_key",
        "apikey",
        "auth",
        "authorization",
        "client_secret",
        "code",
        "credential",
        "id_token",
        "jwt",
        "key",
        "passwd",
        "password",
        "pwd",
        "refresh_token",
        "secret",
        "session",
        "sessionid",
        "sid",
        "sig",
        "signature",
        "token",
    }
)

_KEY_VALUE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"(?i)([a-z][a-z0-9+.\-]*://[^/\s:@]+):([^/\s@]+)@"),
        r"\1:" + REDACTED + "@",
    ),
    (
        re.compile(
            r"(?i)([?&](?:access_token|api_key|apikey|auth|authorization|client_secret|"
            r"code|credential|id_token|jwt|key|passwd|password|pwd|refresh_token|secret|"
            r"session|sessionid|sid|sig|signature|token)=)([^&\s]+)"
        ),
        r"\1" + REDACTED,
    ),
    (
        re.compile(r"(?i)\b(Bearer|Basic|Digest)\s+([A-Za-z0-9._\-+/=]{8,})"),
        r"\1 " + REDACTED,
    ),
    (
        re.compile(
            r"(?i)\b((?:proxy-)?authorization|cookie|set-cookie)\s*[:=]\s*"
            r"((?:bearer|basic|digest)\s+)?([^\s;,]+)"
        ),
        r"\1=" + REDACTED,
    ),
    (
        re.compile(
            r"(?i)\b((?:x-)?(?:api[_-]?key|auth[_-]?token|access[_-]?token|"
            r"refresh[_-]?token|id[_-]?token|csrf[_-]?token|session[_-]?id|"
            r"client[_-]?secret|secret|password|passwd|pwd|token)\s*[:=]\s*)"
            r"('[^']*'|\"[^\"]*\"|[^\s,;&]+)"
        ),
        r"\1" + REDACTED,
    ),
)


def mask(value: str | None, keep: int = 0) -> str:
    """Return a masked representation of a secret.

    Parameters
    ----------
    value:
        The value to mask. ``None`` stays ``None``.
    keep:
        Number of trailing characters that stay visible. The default masks
        the complete value.
    """
    if value is None:
        return ""
    if not value:
        return value
    if keep <= 0:
        return REDACTED
    if len(value) <= keep:
        return REDACTED
    return f"****{value[-keep:]}"


def redact_url(url: str | None) -> str:
    """Return a URL without credentials and without secret parameters.

    The user information of the URL is reduced to the user name, the password
    is removed completely. Query parameters that are known to carry a secret
    lose their value.
    """
    if not url:
        return ""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url

    netloc = parts.netloc
    if "@" in netloc:
        userinfo, _, hostpart = netloc.rpartition("@")
        user, has_password, _ = userinfo.partition(":")
        netloc = f"{user}:{REDACTED}@{hostpart}" if has_password else f"{user}@{hostpart}"

    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        if pairs:
            query = urlencode(
                [
                    (key, REDACTED if key.lower() in SENSITIVE_URL_PARAMETERS else value)
                    for key, value in pairs
                ]
            )

    return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))


def redact_headers(headers: Mapping[str, Any] | None) -> dict[str, str]:
    """Return the headers with the values of sensitive headers masked."""
    if not headers:
        return {}
    redacted: dict[str, str] = {}
    for name, value in headers.items():
        if str(name).lower() in SENSITIVE_HEADERS:
            redacted[str(name)] = REDACTED
        else:
            redacted[str(name)] = redact_text(str(value))
    return redacted


def redact_text(text: str | None) -> str:
    """Mask credentials that appear inside free text.

    Log messages and exception texts regularly contain a header, a token or a
    URL with a password. This function removes that material.
    """
    if not text:
        return ""
    result = text
    for pattern, replacement in _KEY_VALUE_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def redact_value(value: Any) -> Any:
    """Redact a single value of any type."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, Mapping):
        return redact_mapping(value)
    if isinstance(value, (list, tuple)):
        return [redact_value(item) for item in value]
    return value


def redact_mapping(data: Mapping[str, Any] | None) -> dict[str, Any]:
    """Recursively redact a mapping.

    Keys that name a sensitive header or parameter lose their value, every
    other string value is scanned for embedded credentials.
    """
    if not data:
        return {}
    result: dict[str, Any] = {}
    for key, value in data.items():
        name = str(key)
        if name.lower() in SENSITIVE_HEADERS:
            result[name] = REDACTED
            continue
        if name.lower() in SENSITIVE_URL_PARAMETERS:
            result[name] = REDACTED
            continue
        result[name] = redact_value(value)
    return result


def redact_sequence(values: Sequence[Any] | None) -> list[Any]:
    """Redact every item of a sequence."""
    if not values:
        return []
    return [redact_value(value) for value in values]

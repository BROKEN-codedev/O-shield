"""Cross-origin policy checks on supplied observations."""

import re
from collections.abc import Sequence
from urllib.parse import urlsplit

from scanner.models import AssessmentStatus as Status
from scanner.models import Finding, Severity

_ORIGIN = "access-control-allow-origin"
_CREDENTIALS = "access-control-allow-credentials"
_HTTP_ORIGIN_FORM = re.compile(
    r"https?://(?:[a-z0-9._-]+|\[[0-9a-f:.]+\])"
    r"(?::(?P<port>[0-9]{1,5}))?(?P<suffix>[/?#].*)?"
)
_DEFAULT_PORTS = {"http": 80, "https": 443}
_Assessment = tuple[Status, Severity, str]


def analyze_cors(headers: Sequence[tuple[str, str]] | None) -> list[Finding]:
    """Assess only the CORS fields on the supplied response and retain no raw values."""
    status, severity, evidence = _classify_policy(headers)
    return [Finding(
        id="cors-policy",
        category="cors",
        title="Cross-origin resource sharing",
        description="Assesses origin and credentials headers on one observed response.",
        severity=severity,
        status=status,
        evidence=evidence,
        remediation=(
            "Match allowed origins and credential support to the endpoint's intended clients. "
            "Use only the scheme, host, and any non-default port in decimal without leading zeros. "
            "Reserve a wildcard for responses intended for public sharing."
        ),
        reference="https://fetch.spec.whatwg.org/#cors-check",
    )]


def _classify_policy(headers: Sequence[tuple[str, str]] | None) -> _Assessment:
    if headers is None:
        return Status.INCONCLUSIVE, Severity.INFO, "Response headers were unavailable for the CORS check."
    fields: dict[str, list[str]] = {_ORIGIN: [], _CREDENTIALS: []}
    for name, value in headers:
        key = name.lower()
        if key in fields:
            fields[key].append(value.strip(" \t"))

    origins, credentials = fields[_ORIGIN], fields[_CREDENTIALS]
    if not origins:
        return Status.INFORMATIONAL, Severity.INFO, "This response contains no allowed-origin field."
    if len(origins) != 1 or not origins[0] or "," in origins[0]:
        return (
            Status.MISCONFIGURATION, Severity.LOW,
            "The response supplied an empty, repeated, or combined allowed-origin value.",
        )
    if credentials and credentials != ["true"]:
        return (
            Status.MISCONFIGURATION, Severity.LOW,
            "The credentials field must contain one case-sensitive true value when present.",
        )

    origin = origins[0]
    if origin == "*":
        declaration = "This response declares a wildcard origin"
        if credentials:
            declaration += " and the credentials flag"
        return (
            Status.INFORMATIONAL, Severity.INFO,
            f"{declaration}. The wildcard can match in the CORS header check only when the "
            "request credentials mode is not include. The intended sharing policy is unverified.",
        )
    if origin == "null":
        if credentials:
            return (
                Status.POTENTIAL_WEAKNESS, Severity.MEDIUM,
                "This response declares the opaque-origin value and the credentials flag. "
                "The intended sharing policy is unverified.",
            )
        return (
            Status.POTENTIAL_WEAKNESS, Severity.LOW,
            "This response declares the opaque-origin value. The intended sharing policy is unverified.",
        )

    return _classify_http_origin(origin, bool(credentials))


def _classify_http_origin(origin: str, declares_credentials: bool) -> _Assessment:
    unsupported = (
        Status.INCONCLUSIVE, Severity.INFO,
        "The allowed-origin value falls outside this check's supported HTTP(S) origin forms.",
    )
    match = _HTTP_ORIGIN_FORM.fullmatch(origin)
    if match is None:
        return unsupported
    try:
        parsed = urlsplit(origin)
        port = parsed.port
    except ValueError:
        return unsupported
    if match.group("suffix"):
        return (
            Status.MISCONFIGURATION, Severity.LOW,
            "The HTTP(S) allowed-origin value includes a path, query, or fragment. "
            "Serialized request origins contain only a scheme, host, and optional port.",
        )
    if port is not None and (port == _DEFAULT_PORTS[parsed.scheme] or match.group("port") != str(port)):
        return (
            Status.MISCONFIGURATION, Severity.LOW,
            "The HTTP(S) allowed-origin value uses a default port or leading zeros in the port. "
            "These forms cannot match a serialized request origin.",
        )
    if declares_credentials:
        return (
            Status.INFORMATIONAL, Severity.INFO,
            "This response declares a named HTTP(S) origin and the credentials flag. "
            "The request match and the origin allowlist are unverified.",
        )
    return (
        Status.INFORMATIONAL, Severity.INFO,
        "This response declares a named HTTP(S) origin. The request match and the origin allowlist are unverified.",
    )

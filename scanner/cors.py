"""Cross-origin policy checks on supplied observations."""

import re
from collections.abc import Sequence
from urllib.parse import urlsplit

from scanner.models import AssessmentStatus as Status
from scanner.models import Finding, Severity

_ORIGIN = "access-control-allow-origin"
_CREDENTIALS = "access-control-allow-credentials"
_HTTP_ORIGIN = re.compile(r"https?://(?:[a-z0-9._-]+|\[[0-9a-f:.]+\])(?::[0-9]{1,5})?")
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
            "Use a wildcard only for public responses that can be read without credentials."
        ),
        reference="https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS",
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
        return Status.INFORMATIONAL, Severity.INFO, "This response supplied no cross-origin read permission."
    if len(origins) != 1 or not origins[0] or "," in origins[0]:
        return (
            Status.MISCONFIGURATION, Severity.LOW,
            "The response supplied an empty, repeated, or combined allowed-origin value.",
        )
    if credentials and credentials != ["true"]:
        return (
            Status.MISCONFIGURATION, Severity.LOW,
            "A credential field can only contain a single true value.",
        )

    origin = origins[0]
    if origin == "*":
        if credentials:
            return (
                Status.MISCONFIGURATION, Severity.LOW,
                "Browsers reject credentialed reads when the allowed origin is a wildcard.",
            )
        return (
            Status.INFORMATIONAL, Severity.INFO,
            "The wildcard permits cross-origin reads without credentials. Confirm that the response is public.",
        )
    if origin == "null":
        if credentials:
            return (
                Status.POTENTIAL_WEAKNESS, Severity.MEDIUM,
                "The response opts into credentialed CORS for contexts with an opaque origin.",
            )
        return (
            Status.POTENTIAL_WEAKNESS, Severity.LOW,
            "The response permits cross-origin reads from contexts with an opaque origin.",
        )
    if not _is_http_origin(origin):
        return (
            Status.INCONCLUSIVE, Severity.INFO,
            "The allowed-origin value falls outside this check's HTTP(S) origin format.",
        )
    if credentials:
        return (
            Status.INFORMATIONAL, Severity.INFO,
            "This response names an origin and declares the credentials flag. The origin allowlist remains unverified.",
        )
    return (
        Status.INFORMATIONAL, Severity.INFO,
        "This response names one origin. The full origin allowlist remains unverified.",
    )


def _is_http_origin(origin: str) -> bool:
    if not _HTTP_ORIGIN.fullmatch(origin):
        return False
    try:
        # Reading port validates its range, and urlsplit validates bracketed addresses.
        _ = urlsplit(origin).port
    except ValueError:
        return False
    return True

"""Assess a single response's headers without accessing the network."""

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Literal

from scanner.models import AssessmentStatus as Status
from scanner.models import Finding, Severity

_OWS = " \t"
_TOKEN = r"[!#$%&'*+.^_`|~\w-]+"
_QUOTED_STRING = r'"(?:[\t \x21\x23-\x5b\x5d-\x7e\x80-\xff]|\\[\t \x21-\x7e\x80-\xff])*"'
_FIELD_VALUE = rf"(?:{_TOKEN}|{_QUOTED_STRING})"
_LIST_MEMBER = re.compile(
    rf"(?:[\t\x20-\x21\x23-\x2b\x2d-\x7e\x80-\xff]|{_QUOTED_STRING})*(?=,|\Z)",
)
_MEDIA_TYPE = re.compile(
    rf"({_TOKEN}/{_TOKEN})(?:[ \t]*;[ \t]*(?:{_TOKEN}={_FIELD_VALUE})?)*", re.ASCII,
)
_HSTS_DIRECTIVE = re.compile(
    rf"[ \t]*;[ \t]*|[ \t]*({_TOKEN})(?:[ \t]*=[ \t]*({_FIELD_VALUE}))?[ \t]*", re.ASCII,
)
_CSP_FIELD = re.compile(r"[\t\x20-\x7e]*")
_CSP_NAME = re.compile(r"[a-zA-Z0-9-]+")
_HTML_TYPES = {"text/html", "application/xhtml+xml"}
_SCRIPT_WEAK_SOURCES = {
    "*", "http:", "https:", "data:", "blob:", "'unsafe-inline'",
    "'unsafe-eval'", "'wasm-unsafe-eval'",
}
_REFERRER_PRIVATE = {
    "no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin",
}
_REFERRER_PERMISSIVE = {
    "unsafe-url", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin",
}
_REFERRER_TOKEN = re.compile(r"[A-Za-z-]+")
_PERMISSIONS_ENTRY = re.compile(r"([a-z][a-z0-9-]*)=(self|\*|\( *(?:(?:self|\*) *)?\))")
_SENSITIVE_FEATURES = {"camera", "microphone", "geolocation"}
_REFERENCE_BASE = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/"


@dataclass(frozen=True)
class _Check:
    header: str
    description: str
    remediation: str

    @property
    def id(self) -> str:
        return self.header.lower()

    def result(self, status: Status, evidence: str, severity: Severity = Severity.INFO) -> Finding:
        return Finding(
            id=self.id,
            category="headers",
            title=self.header,
            description=self.description,
            severity=severity,
            status=status,
            evidence=evidence,
            remediation=None if status in {Status.PASSED, Status.NOT_APPLICABLE} else self.remediation,
            reference=_REFERENCE_BASE + self.header,
        )


_CSP = _Check(
    "Content-Security-Policy",
    "An enforced policy can limit which scripts a document loads or runs.",
    "Review the document's script sources and enforce a narrow source list "
    "or require nonces or hashes.",
)
_HSTS = _Check(
    "Strict-Transport-Security",
    "HSTS can instruct browsers to use HTTPS for subsequent requests to a host.",
    "Once HTTPS is reliable, send one HSTS header with a positive max-age "
    "on HTTPS responses.",
)
_FRAMING = _Check(
    "X-Frame-Options",
    "A framing policy controls which other pages can embed this document.",
    "Set frame-ancestors in an enforced CSP to match intended embedding. "
    "Use DENY or SAMEORIGIN in X-Frame-Options for legacy browser support.",
)
_NOSNIFF = _Check(
    "X-Content-Type-Options",
    "The nosniff directive tells browsers to respect the declared media type.",
    "Send an accurate Content-Type and one X-Content-Type-Options header with the value nosniff.",
)
_REFERRER = _Check(
    "Referrer-Policy",
    "A referrer policy limits what URL information browsers send as a referrer.",
    "Choose an explicit policy such as strict-origin-when-cross-origin or no-referrer.",
)
_PERMISSIONS = _Check(
    "Permissions-Policy",
    "A permissions policy can restrict access to the camera, microphone, and geolocation.",
    "Disable unused features with () and scope needed features to trusted origins.",
)
_OBSERVED_HEADERS = {check.id for check in (_CSP, _HSTS, _FRAMING, _NOSNIFF, _REFERRER, _PERMISSIONS)} | {
    "content-type", "content-security-policy-report-only",
}


def analyze_headers(
    headers: Mapping[str, str] | Iterable[tuple[str, str]],
    *,
    scheme: Literal["http", "https"] | None,
) -> list[Finding]:
    """Return six findings in stable order from a single response's metadata.

    Pass ordered pairs if a field can occur more than once. For HTTPX headers,
    use ``response.headers.multi_items()`` to preserve field order and repeats.
    ``scheme`` describes the observed response, with ``None`` for unknown.
    """
    if scheme not in {"http", "https", None}:
        raise ValueError("Response scheme must be http or https.")

    fields: dict[str, list[str]] = {}
    items = headers.items() if isinstance(headers, Mapping) else headers
    for name, value in items:
        key = name.lower()
        if key in _OBSERVED_HEADERS:
            fields.setdefault(key, []).append(value.strip(_OWS))

    media_type = _document_context(fields.get("content-type", []))
    csp_values = fields.get(_CSP.id, [])
    policies = _parse_csp(csp_values)
    return [
        _assess_csp(policies, "content-security-policy-report-only" in fields, media_type),
        _assess_hsts(fields.get(_HSTS.id, []), scheme),
        _assess_framing(fields.get(_FRAMING.id, []), policies, media_type),
        _assess_nosniff(fields.get(_NOSNIFF.id, [])),
        _assess_referrer(fields.get(_REFERRER.id, [])),
        _assess_permissions(fields.get(_PERMISSIONS.id, []), media_type),
    ]


def _document_context(values: list[str]) -> bool | None:
    if len(values) != 1:
        return None
    match = _MEDIA_TYPE.fullmatch(values[0])
    if match is None or "*" in match[1].split("/"):
        return None
    return match[1].lower() in _HTML_TYPES


def _split_field_list(values: list[str]) -> list[str] | None:
    """Read members in wire order while leaving quoted strings intact."""
    combined = ", ".join(values)
    members = []
    position = 0
    while True:
        match = _LIST_MEMBER.match(combined, position)
        if match is None:
            return None
        members.append(match[0].strip(_OWS))
        position = match.end()
        if position == len(combined):
            return members
        position += 1


def _scope_document(check: _Check, is_html: bool | None) -> Finding | None:
    if is_html is None:
        return check.result(Status.INCONCLUSIVE, "A single valid Content-Type was unavailable.")
    if not is_html:
        return check.result(Status.NOT_APPLICABLE, "This check covers HTML and XHTML documents.")
    return None


def _parse_csp(values: list[str]) -> list[dict[str, list[str]]] | None:
    policies = []
    for value in values:
        if not _CSP_FIELD.fullmatch(value):
            return None
        for serialized in value.split(","):
            directives: dict[str, list[str]] = {}
            for raw_directive in serialized.split(";"):
                parts = raw_directive.split()
                if parts and _CSP_NAME.fullmatch(parts[0]):
                    # CSP keeps the first occurrence of a directive within a policy.
                    directives.setdefault(parts[0].lower(), parts[1:])
            policies.append(directives)
    return policies


def _assess_csp(
    policies: list[dict[str, list[str]]] | None, report_only: bool, is_html: bool | None,
) -> Finding:
    if scoped := _scope_document(_CSP, is_html):
        return scoped
    if policies is None:
        return _CSP.result(
            Status.INCONCLUSIVE, "The enforcing CSP field contains unexpected characters.",
        )
    if not policies:
        evidence = (
            "Only a report-only CSP header was present."
            if report_only else "No enforcing CSP header was present."
        )
        return _CSP.result(Status.POTENTIAL_WEAKNESS, evidence, Severity.MEDIUM)

    if len(policies) > 1:
        return _CSP.result(
            Status.INCONCLUSIVE, "Multiple enforcing policies need a combined assessment.",
        )
    policy = policies[0]
    if not policy:
        return _CSP.result(
            Status.MISCONFIGURATION, "The enforcing CSP field has no directives.", Severity.LOW,
        )
    if "sandbox" in policy:
        return _CSP.result(
            Status.INCONCLUSIVE, "The CSP sandbox can independently restrict script execution.",
        )
    if {"script-src-elem", "script-src-attr"} & policy.keys():
        return _CSP.result(
            Status.INCONCLUSIVE, "Separate controls for script elements or attributes need review.",
        )

    script_sources = policy.get("script-src", policy.get("default-src"))
    if script_sources is None:
        return _CSP.result(
            Status.POTENTIAL_WEAKNESS,
            "The policy has neither script-src nor its default-src fallback.", Severity.MEDIUM,
        )
    sources = {source.lower() for source in script_sources}
    nonce_or_hash = any(
        source.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for source in sources
    )
    if nonce_or_hash or "'strict-dynamic'" in sources:
        return _CSP.result(
            Status.INCONCLUSIVE, "A policy with nonces, hashes, or strict-dynamic needs review.",
        )
    if sources & _SCRIPT_WEAK_SOURCES:
        return _CSP.result(
            Status.POTENTIAL_WEAKNESS,
            "The script directive contains a broadly permissive source or keyword.", Severity.MEDIUM,
        )
    if sources <= {"'none'", "'self'"}:
        return _CSP.result(
            Status.PASSED, "The script source list is empty or limited to 'none' and 'self'.",
        )
    return _CSP.result(
        Status.INCONCLUSIVE, "The script source list needs review against the application's needs.",
    )


def _hsts_directives(value: str) -> dict[str, str | None] | None:
    directives: dict[str, str | None] = {}
    position = 0
    while position < len(value):
        match = _HSTS_DIRECTIVE.match(value, position)
        if match is None:
            return None
        name, directive_value = match.groups()
        position = match.end()
        if name is None:
            continue
        key = name.lower()
        if key in directives or (position < len(value) and value[position] != ";"):
            return None
        if directive_value and directive_value.startswith('"'):
            directive_value = re.sub(r"\\(.)", r"\1", directive_value[1:-1])
        directives[key] = directive_value
    return directives


def _assess_hsts(values: list[str], scheme: str | None) -> Finding:
    if scheme is None:
        return _HSTS.result(Status.INCONCLUSIVE, "HSTS assessment requires a known response scheme.")
    if scheme == "http":
        return _HSTS.result(Status.NOT_APPLICABLE, "Browsers ignore HSTS on plain HTTP responses.")
    if not values:
        return _HSTS.result(Status.POTENTIAL_WEAKNESS, "This HTTPS response did not include HSTS.", Severity.LOW)

    # RFC 6797 specifies the first field when the response repeats HSTS.
    first_members = _split_field_list(values[:1])
    if first_members is not None and len(first_members) > 1:
        return _HSTS.result(
            Status.INCONCLUSIVE, "The first HSTS field may combine multiple values. Preserve field boundaries.",
        )
    directives = _hsts_directives(values[0])
    if directives is None:
        directives = {}
    max_age = directives.get("max-age")
    if (
        max_age is None or not re.fullmatch(r"[0-9]+", max_age)
        or directives.get("includesubdomains") is not None
    ):
        return _HSTS.result(
            Status.MISCONFIGURATION,
            "The first HSTS field requires valid directives and a numeric max-age.", Severity.LOW,
        )
    if not max_age.strip("0"):
        return _HSTS.result(
            Status.POTENTIAL_WEAKNESS,
            "The first HSTS field sets max-age to zero to clear the policy.", Severity.LOW,
        )
    return _HSTS.result(Status.PASSED, "The first HSTS field sets a positive max-age on HTTPS.")


def _assess_framing(
    values: list[str], policies: list[dict[str, list[str]]] | None, is_html: bool | None,
) -> Finding:
    if scoped := _scope_document(_FRAMING, is_html):
        return scoped
    if policies is None:
        return _FRAMING.result(
            Status.INCONCLUSIVE, "The enforcing CSP field contains unexpected characters.",
        )
    ancestors = [
        {part.lower() for part in policy["frame-ancestors"]}
        for policy in policies if "frame-ancestors" in policy
    ]
    if any(sources in ({"'none'"}, {"'self'"}) for sources in ancestors):
        return _FRAMING.result(
            Status.PASSED, "An enforcing frame-ancestors directive declares only 'none' or 'self'.",
        )
    if ancestors:
        if all(sources == {"*"} for sources in ancestors):
            return _FRAMING.result(
                Status.POTENTIAL_WEAKNESS,
                "The enforced frame-ancestors configuration allows broad embedding.", Severity.MEDIUM,
            )
        return _FRAMING.result(
            Status.INCONCLUSIVE, "The enforced frame-ancestors directive needs review.",
        )

    if not values:
        return _FRAMING.result(
            Status.POTENTIAL_WEAKNESS,
            "No frame-ancestors directive or X-Frame-Options header was observed.", Severity.MEDIUM,
        )
    members = _split_field_list(values)
    if members is None:
        return _FRAMING.result(Status.INCONCLUSIVE, "X-Frame-Options contained malformed field data.")
    options = {member.lower() for member in members}
    if len(options) > 1:
        return _FRAMING.result(Status.INCONCLUSIVE, "X-Frame-Options contained conflicting values.")
    if options <= {"deny", "sameorigin"}:
        return _FRAMING.result(Status.PASSED, "X-Frame-Options consistently declares DENY or SAMEORIGIN.")
    return _FRAMING.result(
        Status.MISCONFIGURATION, "X-Frame-Options requires DENY or SAMEORIGIN.", Severity.LOW,
    )


def _assess_nosniff(values: list[str]) -> Finding:
    if not values:
        return _NOSNIFF.result(Status.POTENTIAL_WEAKNESS, "The response did not declare nosniff.", Severity.LOW)
    members = _split_field_list(values)
    if members is None:
        return _NOSNIFF.result(Status.INCONCLUSIVE, "X-Content-Type-Options contained malformed field data.")
    if members[0].lower() != "nosniff":
        return _NOSNIFF.result(
            Status.MISCONFIGURATION, "The first X-Content-Type-Options value must be nosniff.", Severity.LOW,
        )
    return _NOSNIFF.result(Status.PASSED, "The first X-Content-Type-Options value declares nosniff.")


def _assess_referrer(values: list[str]) -> Finding:
    if not values:
        return _REFERRER.result(
            Status.INFORMATIONAL, "No explicit policy was observed. Browsers use a default policy.",
        )
    members = _split_field_list(values)
    if members is None or any(member and not _REFERRER_TOKEN.fullmatch(member) for member in members):
        return _REFERRER.result(Status.INCONCLUSIVE, "Referrer-Policy contained malformed field data.")
    for policy in reversed(members):
        if policy in _REFERRER_PRIVATE:
            return _REFERRER.result(
                Status.PASSED, "The last recognized directive meets the referrer baseline.",
            )
        if policy in _REFERRER_PERMISSIVE:
            return _REFERRER.result(
                Status.POTENTIAL_WEAKNESS,
                "The last recognized directive permits more referrer data to be sent.",
                Severity.LOW,
            )
    return _REFERRER.result(
        Status.MISCONFIGURATION, "The explicit policy had no recognized directive.", Severity.LOW,
    )


def _assess_permissions(values: list[str], is_html: bool | None) -> Finding:
    if scoped := _scope_document(_PERMISSIONS, is_html):
        return scoped
    if not values:
        return _PERMISSIONS.result(
            Status.INFORMATIONAL, "No explicit policy was observed. Defaults vary by feature.",
        )

    entries: dict[str, str] = {}
    for value in values:
        for field in value.split(","):
            match = _PERMISSIONS_ENTRY.fullmatch(field.strip(_OWS))
            if match is None:
                return _PERMISSIONS.result(
                    Status.INCONCLUSIVE,
                    "The policy uses syntax outside this check's scope.",
                )
            # Structured Field dictionaries use the last value of a repeated key.
            entries[match[1]] = match[2].strip("() ")

    selected = {feature: entries[feature] for feature in _SENSITIVE_FEATURES if feature in entries}
    if any(allowlist == "*" for allowlist in selected.values()):
        return _PERMISSIONS.result(
            Status.POTENTIAL_WEAKNESS,
            "Camera, microphone, or geolocation has a wildcard allowlist.", Severity.LOW,
        )
    if selected.keys() != _SENSITIVE_FEATURES:
        return _PERMISSIONS.result(Status.INFORMATIONAL, "At least one selected feature has no explicit directive.")
    return _PERMISSIONS.result(
        Status.PASSED, "The policy declares empty or self-only allowlists for camera, microphone, and geolocation.",
    )

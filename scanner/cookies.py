"""Cookie attribute checks and redacted findings."""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from scanner.models import AssessmentStatus as Status
from scanner.models import Finding, Severity

_Assessment = tuple[Status, str]
_COOKIE_NAME = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_COOKIE_VALUE = re.compile(r'[!\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]*')
_FIELD = re.compile(r"[\t -~]+")
_EXPIRES = re.compile(
    r"[A-Za-z]{3}, [0-9]{1,2} [A-Za-z]{3} [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} GMT", re.IGNORECASE,
)
_REFERENCE = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie"
_UNCERTAIN = Status.INCONCLUSIVE, "One or more Set-Cookie fields could not be assessed."


@dataclass(frozen=True, slots=True)
class _CookieAttributes:
    secure: bool
    http_only: bool
    same_site: str | None
    repeated_same_site: bool


def analyze_cookies(
    set_cookie_headers: Sequence[str] | None,
    *,
    scheme: Literal["http", "https"] | None,
) -> list[Finding]:
    """Assess separate Set-Cookie values for one response without retaining names or values."""
    if scheme not in {"http", "https", None}:
        raise ValueError("Response scheme must be http or https.")
    if set_cookie_headers is None:
        secure = http_only = same_site = (Status.INCONCLUSIVE, "Response headers were unavailable for this check.")
    elif not set_cookie_headers:
        secure = http_only = same_site = (
            Status.NOT_APPLICABLE, "The response contained no Set-Cookie fields.",
        )
    else:
        cookies = [
            cookie for header in set_cookie_headers if (cookie := _parse_attributes(header)) is not None
        ]
        partial = len(cookies) != len(set_cookie_headers)
        secure = _assess_secure(cookies, scheme, partial)
        http_only = _assess_http_only(cookies, partial)
        same_site = _assess_same_site(cookies, partial)

    return [
        _finding(
            "cookie-secure", "Cookie Secure attribute",
            "Checks Secure on the observed Set-Cookie fields.",
            secure, "Send sensitive cookies over HTTPS with the Secure attribute.",
        ),
        _finding(
            "cookie-httponly", "Cookie HttpOnly attribute",
            "Checks HttpOnly on the observed Set-Cookie fields.",
            http_only, "Add HttpOnly to sensitive cookies that do not need access from scripts.",
        ),
        _finding(
            "cookie-samesite", "Cookie SameSite attribute",
            "Checks explicit SameSite settings on observed fields.",
            same_site,
            "Choose SameSite=Lax or Strict when compatible. Pair SameSite=None with Secure when needed.",
        ),
    ]


def _finding(
    finding_id: str, title: str, description: str, assessment: _Assessment, remediation: str,
) -> Finding:
    status, evidence = assessment
    significant = status in {Status.POTENTIAL_WEAKNESS, Status.MISCONFIGURATION}
    return Finding(
        id=finding_id, category="cookies", title=title, description=description,
        severity=Severity.LOW if significant else Severity.INFO,
        status=status, evidence=evidence,
        remediation=None if status in {Status.PASSED, Status.NOT_APPLICABLE} else remediation,
        reference=_REFERENCE,
    )


def _parse_attributes(header: str) -> _CookieAttributes | None:
    if not _FIELD.fullmatch(header):
        return None
    cookie_pair, *attributes = header.split(";")
    name, separator, value = cookie_pair.strip(" \t").partition("=")
    if not separator or not _COOKIE_NAME.fullmatch(name.strip(" \t")):
        return None
    value = value.strip(" \t")
    if value.startswith('"') and value.endswith('"') and len(value) >= 2:
        value = value[1:-1]
    if not _COOKIE_VALUE.fullmatch(value):
        return None

    secure = http_only = repeated_same_site = False
    same_site = None
    for attribute in attributes:
        attr_name, _, attr_value = attribute.strip(" \t").partition("=")
        attr_name = attr_name.strip(" \t").lower()
        attr_value = attr_value.strip(" \t")
        if not attr_name and not attr_value:
            continue
        if not _COOKIE_NAME.fullmatch(attr_name):
            return None
        if "," in attr_value and not (attr_name == "expires" and _EXPIRES.fullmatch(attr_value)):
            return None
        if attr_name == "secure":
            secure = True
        elif attr_name == "httponly":
            http_only = True
        elif attr_name == "samesite":
            repeated_same_site = same_site is not None
            option = attr_value.lower()
            same_site = option if option in {"lax", "strict", "none"} else "invalid"
    return _CookieAttributes(secure, http_only, same_site, repeated_same_site)


def _assess_secure(cookies: list[_CookieAttributes], scheme: str | None, partial: bool) -> _Assessment:
    if scheme == "http" and cookies:
        return Status.POTENTIAL_WEAKNESS, "This plain HTTP response included a parseable Set-Cookie field."
    if any(not cookie.secure for cookie in cookies):
        return Status.POTENTIAL_WEAKNESS, "At least one parseable Set-Cookie field omitted Secure."
    if partial:
        return _UNCERTAIN
    if scheme is None:
        return Status.INCONCLUSIVE, "The fields declared Secure. The response scheme was unavailable."
    return Status.PASSED, "Every observed Set-Cookie field declared Secure over HTTPS."


def _assess_http_only(cookies: list[_CookieAttributes], partial: bool) -> _Assessment:
    if any(not cookie.http_only for cookie in cookies):
        return Status.POTENTIAL_WEAKNESS, "At least one parseable Set-Cookie field omitted HttpOnly."
    if partial:
        return _UNCERTAIN
    return Status.PASSED, "Every observed Set-Cookie field declared HttpOnly."


def _assess_same_site(cookies: list[_CookieAttributes], partial: bool) -> _Assessment:
    unambiguous = [cookie for cookie in cookies if not cookie.repeated_same_site]
    if any(cookie.same_site == "invalid" for cookie in unambiguous):
        return Status.MISCONFIGURATION, "A parseable Set-Cookie field had an unrecognized SameSite value."
    if any(cookie.same_site == "none" and not cookie.secure for cookie in unambiguous):
        return Status.MISCONFIGURATION, "A parseable Set-Cookie field declared SameSite=None without Secure."
    if any(cookie.same_site is None for cookie in unambiguous):
        return Status.POTENTIAL_WEAKNESS, "A parseable Set-Cookie field relied on browser SameSite defaults."
    if partial or len(unambiguous) != len(cookies):
        return _UNCERTAIN
    if any(cookie.same_site == "none" for cookie in unambiguous):
        return Status.INFORMATIONAL, "A field opted into cross-site use with SameSite=None and Secure."
    return Status.PASSED, "Every observed Set-Cookie field declared SameSite=Lax or Strict."

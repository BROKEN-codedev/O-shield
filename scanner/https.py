"""Classify HTTPS and first-hop redirect observations offline."""

from enum import StrEnum
from typing import Literal

from scanner.models import AssessmentStatus as Status
from scanner.models import Finding, Severity


class HttpsOutcome(StrEnum):
    """Outcome of observing a response over certificate-verified HTTPS."""

    VERIFIED_RESPONSE = "verified_response"
    TLS_VERIFICATION_FAILED = "tls_verification_failed"
    NETWORK_ERROR = "network_error"
    NOT_ATTEMPTED = "not_attempted"

    @property
    def certificate_verified(self) -> bool | None:
        if self is HttpsOutcome.VERIFIED_RESPONSE:
            return True
        if self is HttpsOutcome.TLS_VERIFICATION_FAILED:
            return False
        return None


_HTTPS_EVIDENCE = {
    HttpsOutcome.VERIFIED_RESPONSE: "A certificate-verified HTTPS connection returned a response.",
    HttpsOutcome.TLS_VERIFICATION_FAILED: "Certificate verification failed for the HTTPS observation.",
    HttpsOutcome.NETWORK_ERROR: "A network error prevented an HTTPS response from being observed.",
    HttpsOutcome.NOT_ATTEMPTED: "The HTTPS observation was skipped.",
}
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}


def analyze_https(
    *,
    https_outcome: HttpsOutcome,
    http_status: int | None,
    redirect_scheme: Literal["http", "https"] | None = None,
    redirect_same_host: bool | None = None,
) -> list[Finding]:
    """Return separate findings for HTTPS availability and the first HTTP redirect.

    A verified HTTPS response counts regardless of its status code. Redirect
    inputs describe the initial plain HTTP response and its resolved first hop.
    """
    https_status = (
        Status.PASSED if https_outcome == HttpsOutcome.VERIFIED_RESPONSE else Status.INCONCLUSIVE
    )
    redirect_status, redirect_evidence = _classify_redirect(
        http_status, redirect_scheme, redirect_same_host,
    )
    return [
        Finding(
            id="https-availability",
            category="https",
            title="HTTPS availability",
            description="Checks whether verified HTTPS returned a response.",
            severity=Severity.INFO,
            status=https_status,
            evidence=_HTTPS_EVIDENCE[https_outcome],
            remediation=None if https_status == Status.PASSED else (
                "Confirm that HTTPS is reachable with a trusted certificate for the hostname."
            ),
            reference="https://www.rfc-editor.org/rfc/rfc9110.html#section-4.3.4",
        ),
        Finding(
            id="http-to-https-redirect",
            category="https",
            title="HTTP-to-HTTPS redirect",
            description="Checks the initial plain HTTP response and the destination of its first redirect.",
            severity=Severity.LOW if redirect_status == Status.POTENTIAL_WEAKNESS else Severity.INFO,
            status=redirect_status,
            evidence=redirect_evidence,
            remediation=None if redirect_status == Status.PASSED else (
                "Verify the intended HTTPS destination and review the initial HTTP response."
            ),
            reference="https://www.rfc-editor.org/rfc/rfc9110.html#section-15.4",
        ),
    ]


def _classify_redirect(
    http_status: int | None,
    redirect_scheme: Literal["http", "https"] | None,
    redirect_same_host: bool | None,
) -> tuple[Status, str]:
    if not isinstance(http_status, int) or not 200 <= http_status <= 599:
        return Status.INCONCLUSIVE, "No valid final status was available for the plain HTTP response."
    if 200 <= http_status < 300:
        return (
            Status.POTENTIAL_WEAKNESS,
            "The observed request succeeded over plain HTTP without a redirect.",
        )
    if http_status not in _REDIRECT_STATUSES:
        return (
            Status.INCONCLUSIVE,
            "The plain HTTP status gave insufficient evidence of an upgrade or a successful response.",
        )
    if redirect_scheme == "http":
        return Status.POTENTIAL_WEAKNESS, "The first redirect points to plain HTTP."
    if redirect_scheme == "https":
        if redirect_same_host is True:
            return Status.PASSED, "The first redirect points to HTTPS on the same host."
        if redirect_same_host is False:
            return Status.INCONCLUSIVE, "The first redirect points to HTTPS on a different host."
    return Status.INCONCLUSIVE, "The scheme or host of the first redirect could not be classified."

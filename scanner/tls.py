"""TLS certificate and connection metadata checks."""

from datetime import datetime, timedelta, timezone

from scanner.models import AssessmentStatus as Status
from scanner.models import Finding, Severity

_Assessment = tuple[Status, Severity, str]
_RENEWAL_WINDOW_SECONDS = timedelta(days=30).total_seconds()
_CERTIFICATE_REFERENCE = "https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1.2.5"
_TLS_REFERENCE = "https://www.rfc-editor.org/rfc/rfc9325.html"
_MODERN_VERSIONS = {"TLSV1.2": "TLS 1.2", "TLSV1.3": "TLS 1.3"}
_DEPRECATED_VERSIONS = {"SSLV2", "SSLV3", "TLSV1", "TLSV1.0", "TLSV1.1"}
_TLS_BEFORE_1_3 = {"TLSV1", "TLSV1.0", "TLSV1.1", "TLSV1.2"}
# Match complete OpenSSL suite names to classify legacy cipher evidence.
_LEGACY_CIPHERS = {
    "NULL-MD5", "NULL-SHA", "RC4-MD5", "RC4-SHA", "DES-CBC3-SHA",
    "ADH-RC4-MD5", "ADH-DES-CBC3-SHA", "ADH-AES128-SHA", "ADH-AES256-SHA",
    "DHE-DSS-DES-CBC3-SHA", "DHE-RSA-DES-CBC3-SHA",
    "ECDHE-ECDSA-RC4-SHA", "ECDHE-RSA-RC4-SHA", "ECDHE-PSK-RC4-SHA",
}
_BASELINE_CIPHERS = {
    "TLSV1.3": {
        "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256",
    },
    "TLSV1.2": {
        "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-ECDSA-AES256-GCM-SHA384",
        "ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-RSA-AES256-GCM-SHA384",
        "ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-RSA-CHACHA20-POLY1305",
    },
}


def seconds_until_expiry(expires_at: datetime, checked_at: datetime) -> float:
    """Return the signed number of seconds until the certificate expires."""
    if expires_at.utcoffset() is not None and checked_at.utcoffset() is not None:
        expires_at = expires_at.astimezone(timezone.utc)
        checked_at = checked_at.astimezone(timezone.utc)
    remaining = expires_at - checked_at
    return remaining.total_seconds()


def analyze_tls(
    *,
    verified: bool | None,
    expires_at: datetime | None,
    checked_at: datetime,
    version: str | None,
    cipher: str | None,
) -> list[Finding]:
    """Classify supplied certificate and negotiated TLS metadata offline.

    ``verified`` describes the recorded certificate verification outcome.
    Expiry assessment requires timezone-aware timestamps. ``version`` and
    ``cipher`` describe one session and use Python SSL's identifier format.
    """
    normalized_version = version.strip().upper() if version else ""
    return [
        _finding(
            "tls-certificate-verification", "TLS certificate verification",
            "Reports the certificate verification result for the observed connection.",
            _classify_verification(verified),
            "Check the hostname, certificate chain, validity, and the client's trust store.",
            "https://www.rfc-editor.org/rfc/rfc9525.html",
        ),
        _finding(
            "tls-certificate-expiry", "TLS certificate expiry",
            "Compares the supplied expiry timestamp with the recorded check time.",
            _classify_expiry(expires_at, checked_at),
            "Renew the certificate and verify that automated renewal works.",
            _CERTIFICATE_REFERENCE,
        ),
        _finding(
            "tls-negotiated-version", "Negotiated TLS version",
            "Assesses one negotiated version. The full set of supported versions remains unmeasured.",
            _classify_version(normalized_version),
            "Review the server's protocol policy and require TLS 1.2 or newer.",
            _TLS_REFERENCE,
        ),
        _finding(
            "tls-negotiated-cipher", "Negotiated TLS cipher",
            "Compares the observed cipher with a baseline of recognized cipher suites.",
            _classify_cipher(normalized_version, cipher),
            "Review the negotiated cipher and prefer authenticated modern cipher suites.",
            _TLS_REFERENCE,
        ),
    ]


def _finding(
    finding_id: str, title: str, description: str, assessment: _Assessment,
    remediation: str, reference: str,
) -> Finding:
    status, severity, evidence = assessment
    return Finding(
        id=finding_id, category="tls", title=title, description=description,
        status=status, severity=severity, evidence=evidence,
        remediation=None if status == Status.PASSED else remediation, reference=reference,
    )


def _classify_verification(verified: bool | None) -> _Assessment:
    if verified is True:
        return Status.PASSED, Severity.INFO, "The observed peer certificate passed verification."
    if verified is False:
        return Status.POTENTIAL_WEAKNESS, Severity.HIGH, "The observed certificate failed verification."
    return Status.INCONCLUSIVE, Severity.INFO, "No certificate verification result was supplied."


def _classify_expiry(expires_at: datetime | None, checked_at: datetime) -> _Assessment:
    if expires_at is None or expires_at.utcoffset() is None or checked_at.utcoffset() is None:
        return Status.INCONCLUSIVE, Severity.INFO, "Timezone-aware expiry and check times are required."
    try:
        remaining = seconds_until_expiry(expires_at, checked_at)
    except OverflowError:
        return Status.INCONCLUSIVE, Severity.INFO, "A supplied timestamp exceeded the supported UTC range."
    if remaining < 0:
        return Status.MISCONFIGURATION, Severity.HIGH, "The observed certificate had passed its expiry time."
    if remaining <= _RENEWAL_WINDOW_SECONDS:
        return Status.POTENTIAL_WEAKNESS, Severity.LOW, "The certificate was at expiry or within 30 days of it."
    return Status.PASSED, Severity.INFO, "The expiry timestamp was more than 30 days after the check time."


def _classify_version(version: str) -> _Assessment:
    if label := _MODERN_VERSIONS.get(version):
        return Status.PASSED, Severity.INFO, f"The observed session negotiated {label}."
    if version in _DEPRECATED_VERSIONS:
        return (
            Status.POTENTIAL_WEAKNESS, Severity.MEDIUM,
            "The observed session negotiated a deprecated protocol version.",
        )
    return Status.INCONCLUSIVE, Severity.INFO, "No recognized negotiated protocol version was supplied."


def _classify_cipher(version: str, cipher: str | None) -> _Assessment:
    if not cipher:
        return Status.INCONCLUSIVE, Severity.INFO, "No negotiated cipher was supplied."
    cipher_name = cipher.strip().upper()
    if cipher_name in _LEGACY_CIPHERS and (not version or version in _TLS_BEFORE_1_3):
        return (
            Status.POTENTIAL_WEAKNESS, Severity.MEDIUM,
            "The observed cipher matches a known legacy or unauthenticated suite.",
        )
    if cipher_name in _BASELINE_CIPHERS.get(version, ()):
        return Status.PASSED, Severity.INFO, "The observed cipher meets the baseline for this version."
    return Status.INCONCLUSIVE, Severity.INFO, "The cipher and version fall outside this check's baseline."

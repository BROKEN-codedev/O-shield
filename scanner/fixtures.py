"""Built-in observations used by the local O-Shield demo."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from types import MappingProxyType

from scanner.https import HttpsOutcome
from scanner.network import Observation


@dataclass(frozen=True, slots=True)
class ScenarioSummary:
    id: str
    title: str
    description: str


@dataclass(frozen=True, slots=True)
class FixtureScenario:
    summary: ScenarioSummary
    observation: Observation


_CHECKED_AT = datetime(2026, 12, 8, 12, tzinfo=timezone.utc)

SCENARIOS = MappingProxyType({
    "needs-attention": FixtureScenario(
        ScenarioSummary(
            "needs-attention", "Needs attention",
            "Simulated HTML with an HTTP response, broad browser policies, and a certificate nearing expiry.",
        ),
        Observation(
            checked_at=_CHECKED_AT,
            https_outcome=HttpsOutcome.VERIFIED_RESPONSE,
            http_status=200,
            response_scheme="https",
            headers=(
                ("Content-Type", "text/html; charset=utf-8"),
                ("Content-Security-Policy", "script-src *"),
                ("Referrer-Policy", "unsafe-url"),
                ("Permissions-Policy", "camera=*, microphone=(), geolocation=()"),
                ("Set-Cookie", "demo_session=fixture-only; Path=/; SameSite=None"),
                ("Access-Control-Allow-Origin", "*"),
                ("Access-Control-Allow-Credentials", "true"),
            ),
            tls_verified=True,
            certificate_expires_at=_CHECKED_AT + timedelta(days=5),
            tls_version="TLSv1.2",
            cipher="ECDHE-RSA-AES128-GCM-SHA256",
        ),
    ),
    "hardened": FixtureScenario(
        ScenarioSummary(
            "hardened", "Hardened configuration",
            "Simulated follow-up with a same-host HTTPS redirect and narrower browser policies.",
        ),
        Observation(
            checked_at=_CHECKED_AT,
            https_outcome=HttpsOutcome.VERIFIED_RESPONSE,
            http_status=308,
            redirect_scheme="https",
            redirect_same_host=True,
            response_scheme="https",
            headers=(
                ("Content-Type", "text/html; charset=utf-8"),
                ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
                ("Strict-Transport-Security", "max-age=31536000"),
                ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "strict-origin-when-cross-origin"),
                ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
                ("Set-Cookie", "demo_session=fixture-only; Path=/; Secure; HttpOnly; SameSite=Lax"),
            ),
            tls_verified=True,
            certificate_expires_at=_CHECKED_AT + timedelta(days=90),
            tls_version="TLSv1.3",
            cipher="TLS_AES_128_GCM_SHA256",
        ),
    ),
    "incomplete": FixtureScenario(
        ScenarioSummary(
            "incomplete", "Incomplete observation",
            "Simulated transport failure with insufficient metadata for a score.",
        ),
        Observation(checked_at=_CHECKED_AT, https_outcome=HttpsOutcome.NETWORK_ERROR),
    ),
})

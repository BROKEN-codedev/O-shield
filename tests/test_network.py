"""Tests for transport safeguards using controlled observations."""

import socket
from datetime import datetime, timedelta, timezone

import pytest

from scanner.engine import analyze_observation, compare_scans, run_scan
from scanner.fixtures import ScenarioSummary
from scanner.https import HttpsOutcome
from scanner.network import Observation


def test_offline_engine_never_opens_sockets_or_resolves_destinations(monkeypatch):
    def reject_network(*_args, **_kwargs):
        raise AssertionError("Offline analysis attempted network access")

    with monkeypatch.context() as offline:
        offline.setattr(socket, "socket", reject_network)
        offline.setattr(socket, "getaddrinfo", reject_network)
        report = run_scan("needs-attention")
        comparison = compare_scans("needs-attention", "hardened")

    assert report.findings
    assert comparison.changes


@pytest.mark.parametrize(("outcome", "verified"), [
    (HttpsOutcome.VERIFIED_RESPONSE, False),
    (HttpsOutcome.TLS_VERIFICATION_FAILED, True),
])
def test_observation_rejects_conflicting_certificate_results(outcome, verified):
    with pytest.raises(ValueError, match="certificate outcomes conflict"):
        Observation(
            checked_at=datetime(2026, 12, 8, tzinfo=timezone.utc),
            https_outcome=outcome,
            tls_verified=verified,
        )


@pytest.mark.parametrize(("outcome", "verified", "verification_status"), [
    (HttpsOutcome.NETWORK_ERROR, True, "passed"),
    (HttpsOutcome.NOT_ATTEMPTED, False, "potential_weakness"),
    (HttpsOutcome.NOT_ATTEMPTED, None, "inconclusive"),
])
def test_plain_http_and_tls_evidence_survive_an_unobserved_https_response(
    outcome, verified, verification_status,
):
    checked_at = datetime(2026, 12, 8, tzinfo=timezone.utc)
    observation = Observation(
        checked_at=checked_at,
        https_outcome=outcome,
        http_status=308,
        redirect_scheme="https",
        redirect_same_host=True,
        tls_verified=verified,
        certificate_expires_at=checked_at + timedelta(days=60),
        tls_version="TLSv1.3",
        cipher="TLS_AES_128_GCM_SHA256",
    )

    summary = ScenarioSummary("synthetic", "Synthetic", "Synthetic transport metadata.")
    report = analyze_observation(observation, summary, mode="fixture")
    findings = {finding.id: finding.status for finding in report.findings}

    assert findings["https-availability"] == "inconclusive"
    assert findings["http-to-https-redirect"] == "passed"
    assert findings["tls-certificate-verification"] == verification_status
    assert findings["tls-certificate-expiry"] == "passed"
    assert findings["tls-negotiated-version"] == "passed"
    assert findings["tls-negotiated-cipher"] == "passed"

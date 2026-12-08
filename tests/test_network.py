"""Tests for transport safeguards using controlled observations."""

import socket
from datetime import datetime, timezone

import pytest

from scanner.engine import compare_scans, run_scan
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

"""Tests for TLS observation analysis."""

import json
from dataclasses import asdict
from datetime import datetime, timedelta, timezone, tzinfo

import pytest

from scanner.tls import analyze_tls, seconds_until_expiry

_CHECKED_AT = datetime(2026, 12, 8, 12, tzinfo=timezone.utc)


def test_seconds_until_expiry_returns_signed_seconds():
    expires_at = datetime(2026, 12, 7, 12, tzinfo=timezone.utc)
    checked_before = datetime(2026, 12, 7, 11, tzinfo=timezone.utc)
    checked_after = datetime(2026, 12, 7, 13, tzinfo=timezone.utc)

    assert seconds_until_expiry(expires_at, checked_before) == 3600.0
    assert seconds_until_expiry(expires_at, expires_at) == 0.0
    assert seconds_until_expiry(expires_at, checked_after) == -3600.0


def test_seconds_until_expiry_accounts_for_a_clock_moving_back():
    class ClockChange(tzinfo):
        def utcoffset(self, timestamp):
            return timedelta(hours=-5 if timestamp.fold else -4)

    zone = ClockChange()
    check_time = datetime(2026, 11, 1, 1, 45, tzinfo=zone, fold=0)
    expiry_time = datetime(2026, 11, 1, 1, 15, tzinfo=zone, fold=1)

    assert seconds_until_expiry(expiry_time, check_time) == 1800.0


def _check_tls(**overrides):
    inputs = {
        "verified": True,
        "expires_at": _CHECKED_AT + timedelta(days=90),
        "checked_at": _CHECKED_AT,
        "version": "TLSv1.3",
        "cipher": "TLS_AES_128_GCM_SHA256",
    }
    inputs.update(overrides)
    return {item.id: item for item in analyze_tls(**inputs)}


def test_modern_verified_negotiation_passes_only_observed_baseline():
    results = _check_tls()

    assert list(results) == [
        "tls-certificate-verification", "tls-certificate-expiry",
        "tls-negotiated-version", "tls-negotiated-cipher",
    ]
    assert all(item.status == "passed" for item in results.values())
    assert "supported versions" in results["tls-negotiated-version"].description


def test_unknown_tls_observations_are_separately_inconclusive():
    results = _check_tls(verified=None, expires_at=None, version=None, cipher=None)

    assert all(item.status == "inconclusive" for item in results.values())


def test_failed_certificate_verification_does_not_assume_a_server_side_cause():
    item = _check_tls(verified=False)["tls-certificate-verification"]

    assert item.status == "potential_weakness"
    assert item.severity == "high"


@pytest.mark.parametrize("offset,status", [
    (timedelta(seconds=-1), "misconfiguration"),
    (timedelta(0), "potential_weakness"),
    (timedelta(days=30), "potential_weakness"),
    (timedelta(days=30, seconds=1), "passed"),
])
def test_expiry_uses_thirty_day_boundary(offset, status):
    item = _check_tls(expires_at=_CHECKED_AT + offset)["tls-certificate-expiry"]

    assert item.status == status


def test_naive_expiry_timestamp_is_inconclusive():
    item = _check_tls(expires_at=_CHECKED_AT.replace(tzinfo=None))["tls-certificate-expiry"]

    assert item.status == "inconclusive"


def test_expiry_timestamp_outside_utc_datetime_range_is_inconclusive():
    too_late = datetime.max.replace(tzinfo=timezone(timedelta(hours=-1)))

    item = _check_tls(expires_at=too_late)["tls-certificate-expiry"]

    assert item.status == "inconclusive"


@pytest.mark.parametrize("version,cipher,status", [
    ("TLSv1", "ECDHE-RSA-RC4-SHA", "potential_weakness"),
    (None, "RC4-SHA", "potential_weakness"),
    ("TLSv1.2", "DES-CBC3-SHA", "potential_weakness"),
    ("TLSv1.2", "ECDHE-RSA-AES128-GCM-SHA256", "passed"),
    ("TLSv1.3", "ECDHE-RSA-AES128-GCM-SHA256", "inconclusive"),
    ("TLSv1.3", "ECDHE-RSA-RC4-SHA", "inconclusive"),
    ("opaque-version-fixture", "RC4-SHA", "inconclusive"),
    (None, "TLS_AES_128_GCM_SHA256", "inconclusive"),
    ("TLSv1.2", "opaque-RC4-fixture", "inconclusive"),
    ("TLSv1.2", "opaque-cipher-fixture", "inconclusive"),
])
def test_negotiated_cipher_uses_a_bounded_baseline(version, cipher, status):
    results = _check_tls(version=version, cipher=cipher)

    assert results["tls-negotiated-cipher"].status == status
    if version == "TLSv1":
        assert results["tls-negotiated-version"].status == "potential_weakness"


@pytest.mark.parametrize("version,status", [
    (" TLSv1.2 ", "passed"),
    ("TLSv1.3", "passed"),
    ("TLSv1.1", "potential_weakness"),
    ("TLSv1.0", "potential_weakness"),
    (None, "inconclusive"),
    ("TLSv1.4", "inconclusive"),
])
def test_negotiated_version_uses_only_its_own_observation(version, status):
    result = _check_tls(verified=None, expires_at=None, version=version, cipher=None)

    assert result["tls-negotiated-version"].status == status
    assert result["tls-negotiated-cipher"].status == "inconclusive"


def test_tls_report_omits_unrecognized_metadata_values():
    results = _check_tls(version="private-protocol-value", cipher="private-cipher-value")

    assert "private-" not in json.dumps([asdict(item) for item in results.values()])

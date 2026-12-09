"""Tests for importing local observations and excluding raw evidence."""

import json
from dataclasses import asdict

import pytest

from scanner.observations import InvalidObservation, scan_file


def test_local_scan_preserves_duplicate_headers_without_serializing_values(tmp_path):
    source = tmp_path / "private-filename.json"
    source.write_text(json.dumps({
        "checked_at": "2026-12-08T12:00:00Z",
        "https_outcome": "verified_response",
        "headers": [
            ["Content-Type", "text/html"],
            ["Referrer-Policy", "unsafe-url"],
            ["Referrer-Policy", "no-referrer"],
            ["Set-Cookie", "private-name=private-value; Secure; HttpOnly; SameSite=Lax"],
        ],
    }))

    report = scan_file(source)
    assert report.observation_mode == "local-file"
    referrer = next(item for item in report.findings if item.id == "referrer-policy")
    assert referrer.status == "passed"
    output = json.dumps(asdict(report))
    assert "private-" not in output


@pytest.mark.parametrize("payload", [
    '{"checked_at":"2026-12-08T12:00:00","https_outcome":"verified_response"}',
    '{"checked_at":"2026-12-08T12:00:00Z","https_outcome":"verified_response","url":"private-url"}',
    "x" * (64 * 1024 + 1),
])
def test_local_import_rejects_invalid_input_without_echoing_it(tmp_path, payload):
    source = tmp_path / "private-filename.json"
    source.write_text(payload)
    with pytest.raises(InvalidObservation) as error:
        scan_file(source)
    assert "private-" not in str(error.value)


@pytest.mark.parametrize(("outcome", "verified"), [
    ("verified_response", False),
    ("tls_verification_failed", True),
])
def test_local_import_rejects_conflicting_certificate_outcomes(tmp_path, outcome, verified):
    source = tmp_path / "observation.json"
    source.write_text(json.dumps({
        "checked_at": "2026-12-08T12:00:00Z",
        "https_outcome": outcome,
        "tls_verified": verified,
    }))
    with pytest.raises(InvalidObservation, match="schema"):
        scan_file(source)


@pytest.mark.parametrize(("outcome", "status"), [
    ("verified_response", "passed"),
    ("tls_verification_failed", "potential_weakness"),
    ("network_error", "inconclusive"),
    ("not_attempted", "inconclusive"),
])
def test_certificate_finding_respects_a_definite_https_outcome(tmp_path, outcome, status):
    source = tmp_path / "observation.json"
    source.write_text(json.dumps({
        "checked_at": "2026-12-08T12:00:00Z",
        "https_outcome": outcome,
    }))

    report = scan_file(source)
    verification = next(item for item in report.findings if item.id == "tls-certificate-verification")
    assert verification.status == status


def test_unknown_http_headers_preserve_scheme_based_inapplicability(tmp_path):
    source = tmp_path / "observation.json"
    source.write_text(json.dumps({
        "checked_at": "2026-12-08T12:00:00Z",
        "https_outcome": "not_attempted",
        "http_status": 200,
        "response_scheme": "http",
    }))

    findings = {item.id: item for item in scan_file(source).findings}
    assert findings["strict-transport-security"].status == "not_applicable"
    for finding_id in ("cors-policy", "cookie-secure"):
        assert findings[finding_id].status == "inconclusive"
        assert "headers" in findings[finding_id].evidence


@pytest.mark.parametrize(("capture", "expected"), [
    pytest.param(
        {
            "http_status": 308,
            "redirect_scheme": "https",
            "redirect_same_host": True,
            "tls_verified": True,
            "tls_version": "TLSv1.3",
            "cipher": "TLS_AES_128_GCM_SHA256",
            "headers": [
                ["Content-Type", "text/html"],
                ["Content-Type", "text/plain"],
                ["Strict-Transport-Security", "max-age=31536000"],
                ["Set-Cookie", "private-synthetic=demo; Secure=0; HttpOnly; SameSite=None"],
                ["Access-Control-Allow-Origin", "*"],
                ["Access-Control-Allow-Credentials", "true"],
            ],
        },
        {
            "content-security-policy": "inconclusive",
            "strict-transport-security": "inconclusive",
            "https-availability": "inconclusive",
            "http-to-https-redirect": "passed",
            "tls-certificate-verification": "passed",
            "tls-negotiated-cipher": "passed",
            "cookie-secure": "inconclusive",
            "cookie-httponly": "passed",
            "cookie-samesite": "inconclusive",
            "cors-policy": "informational",
        },
        id="partial-and-ambiguous-evidence",
    ),
    pytest.param(
        {"response_scheme": "http", "http_status": 200, "headers": []},
        {
            "strict-transport-security": "not_applicable",
            "https-availability": "inconclusive",
            "http-to-https-redirect": "potential_weakness",
            "tls-certificate-verification": "inconclusive",
            "cookie-secure": "not_applicable",
            "cors-policy": "informational",
        },
        id="empty-headers-and-plain-http",
    ),
])
def test_saved_capture_keeps_evidence_independent_across_categories(tmp_path, capture, expected):
    source = tmp_path / "private-synthetic.json"
    source.write_text(json.dumps({
        "checked_at": "2026-12-08T12:00:00Z",
        "https_outcome": "network_error",
        **capture,
    }))

    report = scan_file(source)
    findings = {item.id: item.status for item in report.findings}

    assert report.schema_version == "1.0"
    assert len(report.findings) == len(findings) == 16
    assert {finding_id: findings[finding_id] for finding_id in expected} == expected
    assert "private-synthetic" not in json.dumps(asdict(report))


@pytest.mark.parametrize(("scheme_field", "hsts_status", "secure_status"), [
    ({}, "inconclusive", "inconclusive"),
    ({"response_scheme": None}, "inconclusive", "inconclusive"),
    ({"response_scheme": "http"}, "not_applicable", "potential_weakness"),
    ({"response_scheme": "https"}, "passed", "passed"),
], ids=["omitted", "null", "http", "https"])
def test_response_scheme_controls_only_scheme_dependent_findings(
    tmp_path, scheme_field, hsts_status, secure_status,
):
    source = tmp_path / "observation.json"
    source.write_text(json.dumps({
        "checked_at": "2026-12-08T12:00:00Z",
        "https_outcome": "verified_response",
        "headers": [
            ["Content-Type", "text/html"],
            ["Strict-Transport-Security", "max-age=31536000"],
            ["X-Content-Type-Options", "nosniff"],
            ["Set-Cookie", "preference=fixture; Secure; HttpOnly; SameSite=Lax"],
        ],
        **scheme_field,
    }))

    findings = {item.id: item for item in scan_file(source).findings}
    assert findings["strict-transport-security"].status == hsts_status
    assert findings["cookie-secure"].status == secure_status
    assert findings["cookie-httponly"].status == "passed"
    assert findings["cookie-samesite"].status == "passed"
    assert findings["x-content-type-options"].status == "passed"
    assert findings["https-availability"].status == "passed"


def test_local_import_rejects_unsupported_response_scheme(tmp_path):
    source = tmp_path / "observation.json"
    source.write_text(json.dumps({
        "checked_at": "2026-12-08T12:00:00Z",
        "https_outcome": "not_attempted",
        "response_scheme": "private-scheme",
    }))

    with pytest.raises(InvalidObservation, match=r"^The observation file does not match the expected schema\.$"):
        scan_file(source)

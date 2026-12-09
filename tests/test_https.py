import json
from dataclasses import asdict

import pytest

from scanner.https import HttpsOutcome, analyze_https
from scanner.models import AssessmentStatus


@pytest.mark.parametrize(
    ("outcome", "expected_status", "evidence_keyword"),
    [
        (HttpsOutcome.VERIFIED_RESPONSE, AssessmentStatus.PASSED, "response"),
        (HttpsOutcome.TLS_VERIFICATION_FAILED, AssessmentStatus.INCONCLUSIVE, "certificate"),
        (HttpsOutcome.NETWORK_ERROR, AssessmentStatus.INCONCLUSIVE, "network"),
        (HttpsOutcome.NOT_ATTEMPTED, AssessmentStatus.INCONCLUSIVE, "skipped"),
    ],
)
def test_https_availability_uses_the_verified_transport_observation(
    outcome, expected_status, evidence_keyword,
):
    availability, _ = analyze_https(https_outcome=outcome, http_status=None)

    assert availability.status == expected_status
    assert evidence_keyword in availability.evidence.lower()


@pytest.mark.parametrize("status_code", [301, 302, 303, 307, 308])
def test_redirect_passes_when_the_first_hop_points_to_same_host_https(status_code):
    _, redirect = analyze_https(
        https_outcome=HttpsOutcome.NOT_ATTEMPTED,
        http_status=status_code,
        redirect_scheme="https",
        redirect_same_host=True,
    )

    assert redirect.status == AssessmentStatus.PASSED
    assert "first" in redirect.evidence.lower()


@pytest.mark.parametrize(
    ("scheme", "same_host", "expected_status"),
    [
        ("http", True, AssessmentStatus.POTENTIAL_WEAKNESS),
        ("http", None, AssessmentStatus.POTENTIAL_WEAKNESS),
        ("https", False, AssessmentStatus.INCONCLUSIVE),
        ("https", None, AssessmentStatus.INCONCLUSIVE),
        (None, True, AssessmentStatus.INCONCLUSIVE),
        (None, None, AssessmentStatus.INCONCLUSIVE),
    ],
)
def test_redirect_distinguishes_plain_http_from_an_unconfirmed_https_destination(
    scheme, same_host, expected_status,
):
    _, redirect = analyze_https(
        https_outcome=HttpsOutcome.VERIFIED_RESPONSE,
        http_status=302,
        redirect_scheme=scheme,
        redirect_same_host=same_host,
    )

    assert redirect.status == expected_status
    assert redirect.remediation


@pytest.mark.parametrize("status_code", [None, 0, 103, 600])
def test_missing_interim_or_invalid_http_status_is_inconclusive(status_code):
    _, redirect = analyze_https(
        https_outcome=HttpsOutcome.VERIFIED_RESPONSE,
        http_status=status_code,
        redirect_scheme="https",
        redirect_same_host=True,
    )

    assert redirect.status == AssessmentStatus.INCONCLUSIVE


@pytest.mark.parametrize("status_code", [200, 204, 206])
def test_successful_plain_http_status_does_not_use_destination_metadata(status_code):
    _, redirect = analyze_https(
        https_outcome=HttpsOutcome.VERIFIED_RESPONSE,
        http_status=status_code,
        redirect_scheme="https",
        redirect_same_host=True,
    )

    assert redirect.status == AssessmentStatus.POTENTIAL_WEAKNESS


@pytest.mark.parametrize("status_code", [300, 304, 305, 306, 399, 404, 429, 500, 599])
def test_other_statuses_do_not_establish_an_https_upgrade_or_a_cleartext_success(status_code):
    availability, redirect = analyze_https(
        https_outcome=HttpsOutcome.VERIFIED_RESPONSE,
        http_status=status_code,
        redirect_scheme="https",
        redirect_same_host=True,
    )

    assert availability.status == AssessmentStatus.PASSED
    assert redirect.status == AssessmentStatus.INCONCLUSIVE


def test_findings_are_independent_and_serialize_in_check_order():
    findings = analyze_https(
        https_outcome=HttpsOutcome.TLS_VERIFICATION_FAILED,
        http_status=301,
        redirect_scheme="https",
        redirect_same_host=True,
    )
    report = json.loads(json.dumps([asdict(finding) for finding in findings]))

    assert [(item["id"], item["status"]) for item in report] == [
        ("https-availability", "inconclusive"),
        ("http-to-https-redirect", "passed"),
    ]

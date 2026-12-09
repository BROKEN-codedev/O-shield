import json
from dataclasses import asdict

import pytest

from scanner.headers import analyze_headers


def findings(*headers, scheme="https", media_type="text/html"):
    if media_type is not None:
        headers = (("Content-Type", media_type), *headers)
    return {result.id: result for result in analyze_headers(headers, scheme=scheme)}


def test_recognizes_six_baselines_with_mixed_case_header_names():
    results = findings(
        ("cOnTeNt-SeCuRiTy-PoLiCy", "default-src 'self'"),
        ("STRICT-TRANSPORT-SECURITY", 'MAX-AGE="31536000"; includeSubDomains'),
        ("X-Frame-Options", "sameorigin"),
        ("x-content-type-options", " NoSniff\t"),
        ("Referrer-Policy", "strict-origin-when-cross-origin"),
        ("PeRmIsSiOnS-PoLiCy", "camera=(), microphone=(self), geolocation=()"),
        media_type="Text/HTML; charset=utf-8",
    )

    assert list(results) == [
        "content-security-policy", "strict-transport-security", "x-frame-options",
        "x-content-type-options", "referrer-policy", "permissions-policy",
    ]
    assert all(result.status == "passed" for result in results.values())


def test_missing_headers_preserve_distinction_between_weakness_and_observation():
    assert {key: value.status for key, value in findings().items()} == {
        "content-security-policy": "potential_weakness",
        "strict-transport-security": "potential_weakness",
        "x-frame-options": "potential_weakness",
        "x-content-type-options": "potential_weakness",
        "referrer-policy": "informational",
        "permissions-policy": "informational",
    }


@pytest.mark.parametrize("media_type,status", [
    ("application/json", "not_applicable"),
    (None, "inconclusive"),
    ("invalid-type", "inconclusive"),
    ("*/*", "inconclusive"),
    ("text/*", "inconclusive"),
    ("text/html; charset=utf-8, application/json", "inconclusive"),
    ("application/xhtml+xml", "potential_weakness"),
])
def test_document_checks_use_content_type_context(media_type, status):
    results = findings(media_type=media_type)
    assert results["content-security-policy"].status == status
    assert results["x-frame-options"].status == status
    assert results["permissions-policy"].status == (
        "informational" if media_type == "application/xhtml+xml" else status
    )
    assert results["x-content-type-options"].status == "potential_weakness"


def test_disagreeing_content_type_fields_are_inconclusive_for_document_checks():
    results = findings(("content-type", "application/json"))
    assert results["content-security-policy"].status == "inconclusive"


def test_non_http_scheme_is_rejected():
    with pytest.raises(ValueError, match="http or https"):
        analyze_headers([], scheme="file")


def test_hsts_cannot_be_assessed_without_response_scheme():
    results = findings(scheme=None)
    assert results["strict-transport-security"].status == "inconclusive"


def test_mapping_input_keeps_the_public_analyzer_convenient_for_simulated_headers():
    results = analyze_headers({"x-content-type-options": "nosniff"}, scheme="https")
    assert {result.id: result.status for result in results}["x-content-type-options"] == "passed"


def test_hsts_is_not_applicable_over_plain_http():
    results = findings(("Strict-Transport-Security", "max-age=31536000"), scheme="http")
    assert results["strict-transport-security"].status == "not_applicable"


@pytest.mark.parametrize("value,status", [
    ("max-age=0", "potential_weakness"),
    ("max-age=0000", "potential_weakness"),
    ("max-age=1", "passed"),
    ("max-age=" + "9" * 4500, "passed"),
    ("max-age=31536000; preload", "passed"),
    ("includeSubDomains", "misconfiguration"),
    ("max-age=١", "misconfiguration"),
    ("max-age=12; max-age=0", "misconfiguration"),
    ("max-age=12; includeSubDomains=false", "misconfiguration"),
    ("max-age=12; extension=", "misconfiguration"),
    ("max-age=12;\r\n includeSubDomains", "misconfiguration"),
    ('max-age=12; extension="a;b"', "passed"),
    ('max-age=12; extension="a,b"', "passed"),
    ("max-age=12, max-age=0", "inconclusive"),
])
def test_hsts_assesses_max_age_and_directive_syntax(value, status):
    assert findings(("Strict-Transport-Security", value))["strict-transport-security"].status == status


def test_hsts_uses_the_first_field_in_wire_order():
    results = findings(
        ("Strict-Transport-Security", "max-age=0"),
        ("strict-transport-security", "max-age=31536000"),
    )
    assert results["strict-transport-security"].status == "potential_weakness"


@pytest.mark.parametrize("policy,status", [
    ("script-src 'none'", "passed"),
    ("default-src 'none'; script-src *", "potential_weakness"),
    ("script-src 'self' 'unsafe-inline'", "potential_weakness"),
    ("script-src 'none' https:", "potential_weakness"),
    ("script-src 'none' 'self'", "passed"),
    ("sandbox; img-src 'self'", "inconclusive"),
    ("sandbox; script-src *", "inconclusive"),
    ("img-src 'self'", "potential_weakness"),
    ("script-src 'self'; script-src-attr 'unsafe-inline'", "inconclusive"),
    ("script-src 'nonce-YWJj' 'unsafe-inline'", "inconclusive"),
    ("script-src 'self'; script-src *", "passed"),
    ("script-src * , script-src 'none'", "inconclusive"),
    ("script-src https://cdn.example", "inconclusive"),
    ("script-src\u00a0'none'", "inconclusive"),
    ("", "misconfiguration"),
])
def test_csp_assesses_the_script_baseline_without_claiming_full_policy_validation(policy, status):
    assert findings(("Content-Security-Policy", policy))["content-security-policy"].status == status


def test_csp_report_only_does_not_enforce_script_or_framing_protection():
    results = findings(("Content-Security-Policy-Report-Only", "default-src 'none'; frame-ancestors 'none'"))
    assert results["content-security-policy"].status == "potential_weakness"
    assert results["x-frame-options"].status == "potential_weakness"


@pytest.mark.parametrize("policy,xfo,status", [
    ("frame-ancestors 'none'", None, "passed"),
    ("frame-ancestors *", "DENY", "potential_weakness"),
    ("frame-ancestors https://partner.example", "DENY", "inconclusive"),
    ("frame-ancestors *, frame-ancestors 'none'", None, "passed"),
    ("default-src 'none'", None, "potential_weakness"),
    ("frame-ancestors", "DENY", "inconclusive"),
    ("frame-ancestors 'nonce-YWJj'", "DENY", "inconclusive"),
    ("frame-ancestors\u00a0'none'", None, "inconclusive"),
    (None, "ALLOW-FROM https://partner.example", "misconfiguration"),
    (None, "DENY, SAMEORIGIN", "inconclusive"),
    (None, "DENY, deny", "passed"),
    (None, '"extension, deny, extension"', "misconfiguration"),
])
def test_framing_accounts_for_enforced_csp_and_legacy_header(policy, xfo, status):
    headers = [(name, value) for name, value in (
        ("Content-Security-Policy", policy), ("X-Frame-Options", xfo),
    ) if value is not None]
    assert findings(*headers)["x-frame-options"].status == status


@pytest.mark.parametrize("values,status", [
    (["sniff"], "misconfiguration"),
    (["nosniff, sniff"], "passed"),
    (["sniff, nosniff"], "misconfiguration"),
    (["NoSniff", "nosniff"], "passed"),
    (["", "nosniff"], "misconfiguration"),
    (['"extension, nosniff, extension"'], "misconfiguration"),
    (['"nosniff'], "inconclusive"),
    (["nosniff"], "passed"),
])
def test_content_type_options_assesses_the_first_value(values, status):
    result = findings(*[("X-Content-Type-Options", value) for value in values])["x-content-type-options"]
    assert result.status == status


@pytest.mark.parametrize("values,status", [
    (["no-referrer, unsafe-url"], "potential_weakness"),
    (["strict-origin, future-policy"], "passed"),
    (["future-policy"], "misconfiguration"),
    (["unsafe-url", "same-origin"], "passed"),
    (["same-origin", '"extension, unsafe-url, extension"'], "inconclusive"),
    (['"extension, same-origin, extension"'], "inconclusive"),
    (["same-origin", '"unclosed'], "inconclusive"),
])
def test_referrer_policy_uses_the_last_recognized_value(values, status):
    results = findings(*[("Referrer-Policy", value) for value in values])
    assert results["referrer-policy"].status == status


@pytest.mark.parametrize("value,status", [
    ("camera=(), microphone=(), geolocation=*", "potential_weakness"),
    ("camera=self, microphone=(self), geolocation=()", "passed"),
    ("camera=()", "informational"),
    ("unrecognized-feature=()", "informational"),
    ("camera none", "inconclusive"),
    ('camera=(self "https://partner.example")', "inconclusive"),
    ("camera=(), camera=*", "potential_weakness"),
    ("camera=(*), microphone=(), geolocation=()", "potential_weakness"),
    ("camera=(), microphone=(), geolocation=(),", "inconclusive"),
    ("camera=(), microphone=(), geolocation=(), other=(@@)", "inconclusive"),
    ("camera = (), microphone=(), geolocation=()", "inconclusive"),
    ("camera=(\tself), microphone=(), geolocation=()", "inconclusive"),
])
def test_permissions_policy_checks_selected_features(value, status):
    assert findings(("Permissions-Policy", value))["permissions-policy"].status == status


def test_permissions_policy_uses_the_last_member_across_fields():
    results = findings(
        ("Permissions-Policy", "camera=*, microphone=(), geolocation=()"),
        ("permissions-policy", "camera=()"),
    )
    assert results["permissions-policy"].status == "passed"


def test_findings_serialize_without_echoing_untrusted_header_values():
    results = findings(
        ("Set-Cookie", "session=private-cookie-value"),
        ("Authorization", "Bearer private-auth-value"),
        ("Content-Security-Policy", "script-src 'nonce-private-nonce-value'"),
        ("Permissions-Policy", 'camera=("https://private-host-value.example")'),
        ("Strict-Transport-Security", "max-age=private-hsts-value"),
    )
    report = json.dumps([asdict(result) for result in results.values()])

    assert "private-" not in report
    assert all(result.evidence and result.remediation and result.reference for result in results.values())

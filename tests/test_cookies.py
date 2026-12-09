"""Tests for cookie assessment and redaction."""

import json
from dataclasses import asdict

import pytest

from scanner.cookies import analyze_cookies


def _assess_cookies(values, scheme="https"):
    return {item.id: item for item in analyze_cookies(values, scheme=scheme)}


def test_cookie_flags_are_case_insensitive_and_fields_keep_expires_commas():
    results = _assess_cookies([
        "token=hidden; secure; HTTPOnly; samesite=Lax; Expires=Wed, 09 Jun 2027 10:18:14 GMT",
        'preference="hidden"; Secure; HttpOnly; SameSite=Strict',
    ])

    assert list(results) == ["cookie-secure", "cookie-httponly", "cookie-samesite"]
    assert all(item.status == "passed" for item in results.values())


@pytest.mark.parametrize("fields,status", [(None, "inconclusive"), ([], "not_applicable")])
def test_cookie_check_distinguishes_unobserved_response_from_no_fields(fields, status):
    assert all(item.status == status for item in _assess_cookies(fields).values())


def test_attribute_omissions_are_weaknesses_without_cookie_intent():
    results = _assess_cookies(["token=hidden; SameSite=Lax", "theme=hidden"])

    assert all(item.status == "potential_weakness" for item in results.values())


def test_http_cookie_observation_cannot_pass_secure_check():
    item = _assess_cookies(["token=hidden; Secure"], scheme="http")["cookie-secure"]

    assert item.status == "potential_weakness"


def test_unknown_scheme_preserves_known_secure_attribute_omission():
    item = _assess_cookies(["preference=fixture; HttpOnly; SameSite=Lax"], scheme=None)["cookie-secure"]

    assert item.status == "potential_weakness"


@pytest.mark.parametrize("attributes,status", [
    ("SameSite=None", "misconfiguration"),
    ("SameSite=None; Secure", "informational"),
    ("SameSite=unknown; Secure", "misconfiguration"),
    ("SameSite=Lax; SameSite=Strict; Secure", "inconclusive"),
])
def test_samesite_flags_require_relevant_context(attributes, status):
    result = _assess_cookies([f"token=hidden; {attributes}"])["cookie-samesite"]

    assert result.status == status


@pytest.mark.parametrize(("fields", "scheme", "expected"), [
    (
        ["demo=sample; Secure; HttpOnly; SameSite=Lax; SameSite=lAx"],
        "https",
        ("passed", "passed", "passed"),
    ),
    (
        ["demo=sample; Secure=0; HttpOnly=yes; SameSite=Lax"],
        "https",
        ("inconclusive", "inconclusive", "passed"),
    ),
    (
        ["demo=sample; Secure=; HttpOnly; SameSite=None"],
        "https",
        ("inconclusive", "passed", "inconclusive"),
    ),
    (
        ["demo=sample; Secure; HttpOnly; SameSite=None"],
        None,
        ("inconclusive", "passed", "inconclusive"),
    ),
    (
        ["demo=sample; Secure; HttpOnly; SameSite=None"],
        "http",
        ("potential_weakness", "passed", "inconclusive"),
    ),
    (
        ["demo=sample; Secure=0; HttpOnly=yes; SameSite=Lax", "other=sample"],
        "https",
        ("potential_weakness", "potential_weakness", "potential_weakness"),
    ),
    (
        ["demo=sample; HttpOnly; SameSite=None", "unparseable field"],
        None,
        ("potential_weakness", "inconclusive", "misconfiguration"),
    ),
])
def test_cookie_checks_preserve_independent_attribute_evidence(fields, scheme, expected):
    assert tuple(item.status for item in analyze_cookies(fields, scheme=scheme)) == expected


@pytest.mark.parametrize("header", [
    "malformed",
    "first=hidden; Secure; HttpOnly; SameSite=Lax, second=hidden",
    "first=hidden; Secure; HttpOnly; SameSite=Lax; Expires=Wed, 09 Jun 2027 10:18:14 GMT, second=hidden",
])
def test_unparseable_field_prevents_a_false_cookie_pass(header):
    results = _assess_cookies(["valid=hidden; Secure; HttpOnly; SameSite=Strict", header])

    assert all(item.status == "inconclusive" for item in results.values())


def test_cookie_findings_omit_names_values_and_attribute_data():
    results = _assess_cookies([
        "private-cookie=private-token; Secure; HttpOnly; Path=/private-path; SameSite=private-policy",
    ])

    assert "private-" not in json.dumps([asdict(item) for item in results.values()])

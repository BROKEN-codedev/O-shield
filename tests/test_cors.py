"""Tests for cross-origin policy assessment."""

import json
from dataclasses import asdict

import pytest

from scanner.cors import analyze_cors


@pytest.mark.parametrize("headers,status", [
    (None, "inconclusive"),
    ([], "informational"),
    ([("Access-Control-Allow-Credentials", "true")], "informational"),
    ([("access-control-allow-origin", " * ")], "informational"),
    ([("Access-Control-Allow-Origin", "null")], "potential_weakness"),
    ([("Access-Control-Allow-Origin", "https://example.test:8443")], "informational"),
    ([("Access-Control-Allow-Origin", "https://[2001:db8::1]")], "informational"),
    ([("Access-Control-Allow-Origin", "https://example.test/a")], "inconclusive"),
    ([("Access-Control-Allow-Origin", "https://example.test:99999")], "inconclusive"),
    ([("Access-Control-Allow-Origin", "https://example.test, https://other.test")], "misconfiguration"),
    ([("Access-Control-Allow-Origin", "*"), ("access-control-allow-origin", "*")], "misconfiguration"),
    ([("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Credentials", "True")], "misconfiguration"),
])
def test_cors_classifies_single_response_metadata(headers, status):
    findings = analyze_cors(headers)

    assert len(findings) == 1
    assert findings[0].id == "cors-policy"
    assert findings[0].status == status


def test_wildcard_with_credentials_is_a_conflict_and_does_not_grant_credentialed_access():
    result, = analyze_cors([
        ("Access-Control-Allow-Origin", "*"),
        ("Access-Control-Allow-Credentials", "true"),
    ])

    assert result.status == "misconfiguration"
    assert "reject credentialed" in result.evidence


def test_credentialed_null_origin_raises_a_contextual_weakness():
    result, = analyze_cors([
        ("Access-Control-Allow-Origin", "null"),
        ("Access-Control-Allow-Credentials", "true"),
    ])

    assert result.status == "potential_weakness"
    assert result.severity == "medium"


def test_single_named_credentialed_origin_does_not_establish_a_safe_allowlist():
    result, = analyze_cors([
        ("Access-Control-Allow-Origin", "https://private-origin.test"),
        ("Access-Control-Allow-Credentials", "true"),
        ("Set-Cookie", "session=private-cookie"),
    ])

    assert result.status == "informational"
    assert "allowlist" in result.evidence
    assert "private-" not in json.dumps(asdict(result))

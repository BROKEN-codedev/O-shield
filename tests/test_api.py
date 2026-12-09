"""Tests for API routes and responses."""

import asyncio

import httpx
import pytest

from api.main import app


def request(method, path, *, application=app, **kwargs):
    async def send():
        transport = httpx.ASGITransport(app=application)
        async with httpx.AsyncClient(transport=transport, base_url="http://localhost") as client:
            return await client.request(method, path, **kwargs)

    return asyncio.run(send())


def test_health_identifies_fixture_mode():
    response = request("GET", "/api/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "observation_mode": "fixture"}


def test_list_returns_the_approved_fixture_catalog():
    response = request("GET", "/api/scenarios")

    assert response.status_code == 200
    entries = response.json()
    assert {entry["id"] for entry in entries} == {
        "hardened", "needs-attention", "incomplete",
    }
    assert all(entry["title"] and entry["description"] for entry in entries)


def test_scan_returns_a_structured_fixture_report():
    response = request("POST", "/api/scans", json={"scenario_id": "needs-attention"})

    assert response.status_code == 200
    report = response.json()
    assert report["observation_mode"] == "fixture"
    assert report["schema_version"] == "1.0"
    assert report["observed_at"] == "2026-12-08T12:00:00+00:00"
    assert report["scenario"]["id"] == "needs-attention"
    assert len(report["findings"]) == 16
    assert report["score"]["total"] == sum(
        item["status"] not in {"informational", "not_applicable"} for item in report["findings"]
    )
    assert any(item["remediation"] for item in report["findings"])


def test_comparison_returns_results_for_both_requested_fixtures():
    response = request(
        "POST",
        "/api/comparisons", json={"before_id": "needs-attention", "after_id": "hardened"},
    )

    assert response.status_code == 200
    report = response.json()
    assert report["before"]["scenario"]["id"] == "needs-attention"
    assert report["after"]["scenario"]["id"] == "hardened"
    assert report["schema_version"] == "1.0"
    assert report["before"]["observed_at"] == report["after"]["observed_at"] == "2026-12-08T12:00:00+00:00"
    assert report["changes"]
    assert any(change["before_status"] != change["after_status"] for change in report["changes"])
    assert any(change["kind"] == "fixed" for change in report["changes"])


def test_unknown_fixture_id_is_rejected_without_reflecting_input():
    private_input = "https://example.invalid/private-token"
    response = request("POST", "/api/scans", json={"scenario_id": private_input})

    assert response.status_code == 404
    assert private_input not in response.text
    assert response.json()["detail"] == "Unknown fixture scenario."


@pytest.mark.parametrize("payload", [
    {"scenario_id": "hardened", "target": "private-validation-token"},
    {"scenario_id": {"credential": "private-validation-token"}},
    {"private-validation-token": "hardened"},
])
def test_invalid_request_omits_untrusted_fields_and_values(payload):
    response = request("POST", "/api/scans", json=payload)

    assert response.status_code == 422
    assert "private-validation-token" not in response.text


def test_malformed_json_omits_untrusted_request_text():
    response = request(
        "POST",
        "/api/scans",
        content='{"scenario_id":"private-validation-token"',
        headers={"Content-Type": "application/json"},
    )

    assert response.status_code == 422
    assert "private-validation-token" not in response.text


@pytest.mark.parametrize("streamed", [False, True])
def test_large_scan_request_is_rejected_before_json_validation(streamed):
    submitted = b'{"scenario_id":"private-token' + b'x' * 6000 + b'"}'

    async def chunks():
        yield submitted[:3000]
        yield submitted[3000:]

    response = request(
        "POST", "/api/scans", content=chunks() if streamed else submitted,
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 413
    assert "private-token" not in response.text


def test_scan_budget_is_shared_across_scan_routes_and_leaves_health_available():
    from api.limits import ScanRequestLimits

    limited = ScanRequestLimits(app, requests_per_minute=1)
    first = request("POST", "/api/scans", application=limited, json={"scenario_id": "hardened"})
    assert first.status_code == 200
    second = request(
        "POST", "/api/comparisons", application=limited,
        json={"before_id": "needs-attention", "after_id": "hardened"},
    )
    assert second.status_code == 429
    assert int(second.headers["Retry-After"]) >= 1
    assert request("GET", "/api/health", application=limited).status_code == 200


def test_simple_cross_origin_post_does_not_consume_scan_budget():
    from api.limits import ScanRequestLimits

    limited = ScanRequestLimits(app, requests_per_minute=1)
    simple_post = request(
        "POST", "/api/scans", application=limited, content="sample",
        headers={"Content-Type": "text/plain", "Origin": "https://example.invalid"},
    )
    assert simple_post.status_code == 415
    legitimate = request(
        "POST", "/api/scans", application=limited, content=b'{"scenario_id":"hardened"}',
        headers={"Content-Type": "application/json; charset=utf-8"},
    )
    assert legitimate.status_code == 200


def test_slow_scan_request_exceeds_total_read_deadline():
    from api.limits import ScanRequestLimits

    async def chunks():
        yield b'{"scenario_id":'
        await asyncio.sleep(0.1)
        yield b'"hardened"}'

    response = request(
        "POST", "/api/scans", content=chunks(),
        headers={"Content-Type": "application/json"},
        application=ScanRequestLimits(app, body_timeout=0.01),
    )
    assert response.status_code == 408


def test_comparison_rejects_unknown_fixture_id_without_reflecting_input():
    response = request(
        "POST",
        "/api/comparisons", json={"before_id": "hardened", "after_id": "private-scenario-token"},
    )

    assert response.status_code == 404
    assert "private-scenario-token" not in response.text


def test_server_accepts_only_loopback_host_names():
    response = request("GET", "/api/health", headers={"Host": "unexpected.example"})
    assert response.status_code == 400


def test_dashboard_and_approved_assets_share_the_api_origin():
    page = request("GET", "/")

    assert page.status_code == 200
    assert "O-Shield" in page.text
    assert request("GET", "/assets/app.js").status_code == 200
    assert request("GET", "/assets/styles.css").status_code == 200
    assert request("GET", "/assets/__init__.py").status_code == 404


def test_interactive_api_docs_and_schema_are_served_same_origin():
    page = request("GET", "/docs")

    assert page.status_code == 200
    assert "/assets/api-docs.js" in page.text
    assert request("GET", "/assets/api-docs.js").status_code == 200
    response = request("GET", "/api/openapi.json")
    assert response.status_code == 200
    assert "/api/scans" in response.json()["paths"]

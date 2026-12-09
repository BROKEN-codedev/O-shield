"""Exercise the fixture dashboard over loopback with a real Chromium browser."""

import asyncio
import json
import os
import socket
from collections.abc import AsyncIterator, Iterator
from datetime import datetime, timezone
from threading import Thread
from time import monotonic, sleep
from typing import Any

import pytest
from fastapi.responses import StreamingResponse
from playwright.sync_api import Browser, Page, Route, expect, sync_playwright
from starlette.types import Receive, Scope, Send
from uvicorn import Config, Server

from api.main import app


async def fixture_app(scope: Scope, receive: Receive, send: Send) -> None:
    if (
        scope["type"] == "http"
        and scope["path"] == "/api/scans"
        and (b"x-test-stall-body", b"1") in scope["headers"]
    ):
        async def stalled_body() -> AsyncIterator[bytes]:
            yield b"{"
            await asyncio.Event().wait()

        await StreamingResponse(stalled_body(), media_type="application/json")(scope, receive, send)
        return
    await app(scope, receive, send)


@pytest.fixture(scope="module")
def base_url() -> Iterator[str]:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        server = Server(Config(fixture_app, log_level="warning", access_log=False, proxy_headers=False))
        thread = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            deadline = monotonic() + 10
            while not server.started:
                if not thread.is_alive() or monotonic() >= deadline:
                    pytest.fail("The loopback fixture server did not start.")
                sleep(0.01)
            yield f"http://127.0.0.1:{port}"
        finally:
            server.should_exit = True
            thread.join(timeout=10)
            if thread.is_alive():
                pytest.fail("The loopback fixture server did not stop.")


@pytest.fixture(scope="module")
def browser() -> Iterator[Browser]:
    with sync_playwright() as playwright:
        instance = playwright.chromium.launch(
            executable_path=os.environ.get("OSHIELD_BROWSER_EXECUTABLE"),
        )
        try:
            yield instance
        finally:
            instance.close()


@pytest.fixture
def dashboard(browser: Browser, base_url: str) -> Iterator[Page]:
    context = browser.new_context(accept_downloads=True, service_workers="block")
    attempted_external_request = False

    def restrict_requests(route: Route) -> None:
        nonlocal attempted_external_request
        if route.request.url.startswith(f"{base_url}/"):
            route.continue_()
        else:
            attempted_external_request = True
            route.abort()

    context.route("**/*", restrict_requests)
    try:
        page = context.new_page()
        page.goto(base_url)
        expect(page.get_by_role("heading", name="Needs attention", level=2)).to_be_visible()
        yield page
    finally:
        context.close()
    assert not attempted_external_request, "The dashboard attempted an out-of-origin request."


def _download_report(page: Page) -> tuple[str, dict[str, Any]]:
    with page.expect_download() as result:
        page.locator("#download-button").click()
    download = result.value
    return download.suggested_filename, json.loads(download.path().read_bytes())


@pytest.mark.parametrize("view", ["dashboard", "explorer"])
def test_stalled_fixture_body_times_out_and_can_retry(
    dashboard: Page, base_url: str, view: str,
) -> None:
    if view == "dashboard":
        _, original_report = _download_report(dashboard)
        dashboard.locator("#scenario-select").select_option("hardened")
        button = dashboard.locator("#scan-button")
        feedback = dashboard.locator("#feedback")
        success = "Fixture scan complete."
    else:
        dashboard.goto(f"{base_url}/docs")
        dashboard.locator("#operation").select_option("scan")
        button = dashboard.locator("#send-request")
        feedback = dashboard.locator("#response-status")
        success = "HTTP 200"

    def stall_body(route: Route) -> None:
        route.continue_(headers={**route.request.headers, "x-test-stall-body": "1"})

    dashboard.route(f"{base_url}/api/scans", stall_body, times=1)
    dashboard.clock.install()
    with dashboard.expect_response(f"{base_url}/api/scans"):
        button.press("Enter")
    expect(button).to_be_disabled()
    dashboard.clock.fast_forward(10_000)

    expect(feedback).to_contain_text("timed out", timeout=1500)
    expect(button).to_be_enabled()
    expect(button).to_be_focused()
    if view == "dashboard":
        expect(dashboard.locator("#report-freshness")).to_contain_text("last successful report")
        assert _download_report(dashboard) == (
            "o-shield-needs-attention-last-successful.json", original_report,
        )

    button.press("Enter")
    expect(feedback).to_have_text(success)
    expect(button).to_be_focused()
    if view == "dashboard":
        expect(dashboard.locator("#report-title")).to_have_text("Hardened configuration")
        expect(dashboard.locator("#report-freshness")).to_be_hidden()
    else:
        report = json.loads(dashboard.locator("#response-content").inner_text())
        assert report["scenario"]["id"] == "needs-attention"


def test_scan_compare_and_download(dashboard: Page, base_url: str) -> None:
    with dashboard.expect_response(f"{base_url}/api/scans") as scan:
        dashboard.locator("#scan-button").click()
    assert scan.value.ok
    actual_report = scan.value.json()
    assert actual_report["scenario"]["id"] == "needs-attention"
    expect(dashboard.locator("#report-schema-version")).to_have_text("1.0")
    expect(dashboard.locator("#report-observed-at")).to_have_attribute(
        "datetime", actual_report["observed_at"],
    )

    with dashboard.expect_response(f"{base_url}/api/comparisons") as comparison:
        dashboard.locator("#compare-button").click()
    assert comparison.value.ok
    actual_comparison = comparison.value.json()
    assert actual_comparison["schema_version"] == "1.0"
    assert actual_comparison["before"]["scenario"]["id"] == "needs-attention"
    assert actual_comparison["after"]["scenario"]["id"] == "hardened"
    assert any(change["kind"] == "fixed" for change in actual_comparison["changes"])
    expect(dashboard.locator("#comparison")).to_be_visible()
    changes = dashboard.locator("#comparison-changes li")
    expect(changes).to_have_count(len(actual_comparison["changes"]))
    expect(changes.filter(has_text="Fixed").first).to_be_visible()
    for field in ("before", "after"):
        score = actual_comparison[field]["score"]
        expect(dashboard.locator(f"#{field}-coverage")).to_contain_text(
            f"{score['assessed']} of {score['total']}",
        )

    filename, report = _download_report(dashboard)
    assert filename == "o-shield-needs-attention.json"
    assert report == actual_report
    assert report["schema_version"] == "1.0"
    assert datetime.fromisoformat(report["observed_at"]) == datetime(
        2026, 12, 8, 12, tzinfo=timezone.utc,
    )
    assert report["observation_mode"] == "fixture"


@pytest.mark.parametrize(("status", "message"), [
    pytest.param(429, "7 seconds", id="rate-limit"),
    pytest.param(422, "fixture request was invalid", id="invalid-request"),
    pytest.param(None, "Could not connect", id="connection-failure"),
    pytest.param(200, "could not be completed", id="malformed-report"),
])
def test_scan_failure_retains_the_report_and_recovery_restores_freshness(
    dashboard: Page, base_url: str, status: int | None, message: str,
) -> None:
    _, original_report = _download_report(dashboard)

    def fail_once(route: Route) -> None:
        if status is None:
            route.abort("connectionfailed")
            return
        if status == 200:
            response = route.fetch(max_redirects=0)
            report = response.json()
            report["findings"] = [None]
            route.fulfill(response=response, json=report)
            return
        route.fulfill(
            status=status,
            headers={"Retry-After": "7"} if status == 429 else None,
            json={"detail": "Simulated fixture API failure."},
        )

    dashboard.route(f"{base_url}/api/scans", fail_once, times=1)
    dashboard.locator("#scenario-select").select_option("hardened")
    scan_button = dashboard.locator("#scan-button")
    scan_button.press("Enter")

    expect(dashboard.locator("#feedback")).to_contain_text(message)
    expect(scan_button).to_be_focused()
    expect(dashboard.locator("#report-title")).to_have_text("Needs attention")
    expect(dashboard.locator("#report-freshness")).to_contain_text("last successful report")
    filename, report = _download_report(dashboard)
    assert filename == "o-shield-needs-attention-last-successful.json"
    assert report == original_report

    with dashboard.expect_response(f"{base_url}/api/scans") as recovery:
        scan_button.press("Enter")
    assert recovery.value.ok
    expect(dashboard.locator("#report-title")).to_have_text("Hardened configuration")
    expect(scan_button).to_be_focused()
    expect(dashboard.locator("#report-freshness")).to_be_hidden()
    expect(dashboard.locator("#download-button")).to_have_text("Download JSON")
    filename, report = _download_report(dashboard)
    assert filename == "o-shield-hardened.json"
    assert report["scenario"]["id"] == "hardened"


@pytest.mark.parametrize(("status", "message"), [
    (429, "7 seconds"),
    (503, "The fixture comparison could not be completed"),
])
def test_failed_comparison_keeps_report_and_can_retry(dashboard: Page, base_url: str, status, message):
    original_download = _download_report(dashboard)

    def fail_once(route: Route) -> None:
        route.fulfill(status=status, headers={"Retry-After": "7"} if status == 429 else None)

    dashboard.route(f"{base_url}/api/comparisons", fail_once, times=1)
    compare_button = dashboard.locator("#compare-button")
    compare_button.press("Enter")

    expect(dashboard.locator("#feedback")).to_contain_text(message)
    expect(compare_button).to_be_focused()
    expect(dashboard.locator("#report-title")).to_have_text("Needs attention")
    assert _download_report(dashboard) == original_download

    with dashboard.expect_response(f"{base_url}/api/comparisons") as retry:
        compare_button.press("Enter")
    assert retry.value.ok
    expect(dashboard.locator("#comparison")).to_be_visible()
    expect(dashboard.locator("#comparison-title")).to_be_focused()

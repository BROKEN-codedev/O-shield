"""Tests for CLI output and exit codes."""

import json
import subprocess
import sys

import pytest


def run_cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "cli", *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )


def test_list_displays_fixture_ids():
    result = run_cli("list")

    assert result.returncode == 0
    for identifier in ("hardened", "needs-attention", "incomplete"):
        assert identifier in result.stdout


def test_scan_human_output_labels_its_observations_as_fixtures():
    result = run_cli("scan", "needs-attention")

    assert result.returncode == 0
    assert "fixture" in result.stdout.lower()
    assert "Score" in result.stdout
    assert "Remediation" in result.stdout


def test_scan_json_returns_the_fixture_report():
    result = run_cli("scan", "incomplete", "--json")

    assert result.returncode == 0
    report = json.loads(result.stdout)
    assert report["scenario"]["id"] == "incomplete"
    assert report["observation_mode"] == "fixture"
    assert report["score"]["assessed"] < report["score"]["total"]


def test_compare_json_returns_before_after_and_findings():
    result = run_cli("compare", "needs-attention", "hardened", "--json")

    assert result.returncode == 0
    report = json.loads(result.stdout)
    assert report["before"]["scenario"]["id"] == "needs-attention"
    assert report["after"]["scenario"]["id"] == "hardened"
    assert report["changes"]


def test_unknown_scenario_returns_an_error_without_echoing_input():
    result = run_cli("scan", "https://example.invalid/private-token")

    assert result.returncode == 2
    assert "Unknown fixture scenario." in result.stderr
    assert "private-token" not in result.stderr
    assert not result.stdout


def test_scan_file_reads_local_metadata_and_labels_its_source(tmp_path):
    observation = tmp_path / "site-observation.json"
    observation.write_text(json.dumps({
        "checked_at": "2026-12-08T12:00:00Z",
        "https_outcome": "verified_response",
        "headers": [
            ["Content-Type", "text/html"],
            ["X-Content-Type-Options", "nosniff"],
            ["Set-Cookie", "session=private-cookie-token; Secure; HttpOnly; SameSite=Strict"],
        ],
    }), encoding="utf-8")

    result = run_cli("scan-file", str(observation), "--json")

    assert result.returncode == 0
    assert "private-cookie-token" not in result.stdout
    assert str(observation) not in result.stdout
    report = json.loads(result.stdout)
    assert report["observation_mode"] == "local-file"
    assert report["scenario"]["id"] == "local-observation"
    assert any(
        item["id"] == "x-content-type-options" and item["status"] == "passed"
        for item in report["findings"]
    )


def test_scan_file_omits_invalid_input_and_path_from_errors(tmp_path):
    observation = tmp_path / "private-file-token.json"
    observation.write_text("private-observation-token", encoding="utf-8")

    result = run_cli("scan-file", str(observation))

    assert result.returncode == 2
    assert "Invalid observation file." in result.stderr
    assert "private-file-token" not in result.stderr
    assert "private-observation-token" not in result.stderr
    assert not result.stdout


@pytest.mark.parametrize("options", [("--host", "0.0.0.0"), ("--port", "70000")])
def test_serve_rejects_external_bind_arguments_and_invalid_ports(options):
    result = run_cli("serve", *options)

    assert result.returncode == 2
    assert "Invalid command or arguments" in result.stderr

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
    assert report["schema_version"] == "1.0"
    assert report["observed_at"] == "2026-12-08T12:00:00+00:00"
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


def test_compare_files_preserves_both_capture_times_and_redacts_inputs(tmp_path):
    before = tmp_path / "private-before-file.json"
    after = tmp_path / "private-after-file.json"
    sample = {
        "https_outcome": "verified_response",
        "headers": [
            ["Strict-Transport-Security", "max-age=31536000"],
            ["Set-Cookie", "session=private-cookie-token; Secure; HttpOnly; SameSite=Lax"],
            ["Authorization", "private-header-token"],
        ],
    }
    before.write_text(json.dumps(dict(sample, checked_at="2026-12-07T19:30:00+05:30")))
    after.write_text(json.dumps(dict(sample, checked_at="2026-12-08T14:30:00Z", response_scheme="https")))

    result = run_cli("compare-files", str(before), str(after), "--json")

    assert result.returncode == 0, result.stderr
    comparison = json.loads(result.stdout)
    assert comparison["schema_version"] == "1.0"
    assert comparison["before"]["observed_at"] == "2026-12-07T19:30:00+05:30"
    assert comparison["after"]["observed_at"] == "2026-12-08T14:30:00+00:00"
    assert comparison["before"]["score"]["assessed"] < comparison["after"]["score"]["assessed"]
    assert {change["kind"] for change in comparison["changes"]} == {"newly_assessed"}
    assert "private-" not in result.stdout

    human = run_cli("compare-files", str(before), str(after))
    assert human.returncode == 0
    assert "Local capture comparison" in human.stdout
    assert "newly assessed" in human.stdout
    assert "private-" not in human.stdout


@pytest.mark.parametrize("invalid_side", ["before", "after"])
def test_compare_files_rejects_invalid_input_on_either_side_without_partial_output(tmp_path, invalid_side):
    before = tmp_path / "private-before.json"
    after = tmp_path / "private-after.json"
    valid = '{"checked_at":"2026-12-08T12:00:00Z","https_outcome":"not_attempted"}'
    for side, file in (("before", before), ("after", after)):
        file.write_text("private-invalid-value" if side == invalid_side else valid)

    result = run_cli("compare-files", str(before), str(after), "--json")

    assert result.returncode == 2
    assert "Invalid observation file." in result.stderr
    assert "private-" not in result.stderr
    assert not result.stdout


@pytest.mark.parametrize(("before_time", "after_time", "exit_code"), [
    ("2026-12-09T13:00:00Z", "2026-12-09T12:00:00Z", 2),
    ("2026-12-09T13:00:00Z", "2026-12-09T13:00:00Z", 0),
    ("2026-12-09T08:00:00-05:00", "2026-12-09T13:00:00Z", 0),
    ("2026-12-09T12:30:00Z", "2026-12-09T08:00:00-05:00", 0),
    ("2026-12-09T08:00:00-05:00", "2026-12-09T12:30:00Z", 2),
])
def test_compare_files_checks_chronology_by_instant(tmp_path, before_time, after_time, exit_code):
    before = tmp_path / "private-before.json"
    after = tmp_path / "private-after.json"
    for path, timestamp in ((before, before_time), (after, after_time)):
        path.write_text(json.dumps({
            "checked_at": timestamp,
            "https_outcome": "not_attempted",
            "headers": [["Set-Cookie", "session=private-cookie-token"]],
        }))

    result = run_cli("compare-files", str(before), str(after), "--json")

    assert result.returncode == exit_code
    assert "private-" not in result.stdout + result.stderr
    if exit_code:
        assert not result.stdout
        assert "AFTER must be captured at or after BEFORE" in result.stderr
        assert before_time not in result.stderr and after_time not in result.stderr
    else:
        assert json.loads(result.stdout)["schema_version"] == "1.0"


@pytest.mark.parametrize("options", [("--host", "0.0.0.0"), ("--port", "70000")])
def test_serve_rejects_external_bind_arguments_and_invalid_ports(options):
    result = run_cli("serve", *options)

    assert result.returncode == 2
    assert "Invalid command or arguments" in result.stderr

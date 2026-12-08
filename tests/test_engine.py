"""Tests for scan orchestration and report assembly."""

import json
from dataclasses import asdict

import pytest

from scanner.engine import compare_scans, list_scenarios, run_scan
from scanner.validators import UnknownScenario


def test_reports_serialize_without_fixture_cookie_contents():
    for scenario in list_scenarios():
        report = run_scan(scenario.id)
        output = json.dumps(asdict(report))
        assert report.observation_mode == "fixture"
        assert report.scenario.id == scenario.id
        assert len({finding.id for finding in report.findings}) == len(report.findings)
        assert "demo_session" not in output
        assert "fixture-only" not in output


def test_incomplete_observation_is_unscored_and_preserves_checks():
    report = run_scan("incomplete")
    assert report.score.value is None
    assert report.score.coverage == 0
    assert {finding.status for finding in report.findings} == {"inconclusive"}


def test_comparison_surfaces_remediation_changes_in_stable_findings():
    comparison = compare_scans("needs-attention", "hardened")
    redirect = next(item for item in comparison.changes if item.id == "http-to-https-redirect")
    assert (redirect.before_status, redirect.after_status) == ("potential_weakness", "passed")
    assert comparison.before.score.value < comparison.after.score.value
    assert compare_scans("hardened", "hardened").changes == []


def test_scenario_selection_does_not_accept_or_echo_a_url():
    with pytest.raises(UnknownScenario, match=r"^Choose a scenario from the fixture catalog\.$"):
        run_scan("https://private-observation.example/path?example=secret")

"""Tests for scan orchestration and report assembly."""

import json
from dataclasses import asdict, replace

import pytest

from scanner.engine import compare_reports, compare_scans, list_scenarios, run_scan
from scanner.models import AssessmentStatus as Status
from scanner.validators import UnknownScenario


def test_reports_serialize_without_fixture_cookie_contents():
    for scenario in list_scenarios():
        report = run_scan(scenario.id)
        output = json.dumps(asdict(report))
        assert report.observation_mode == "fixture"
        assert report.schema_version == "1.0"
        assert report.observed_at == "2026-12-08T12:00:00+00:00"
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
    assert redirect.kind == "fixed"
    assert comparison.schema_version == "1.0"
    assert comparison.before.score.value < comparison.after.score.value
    assert compare_scans("hardened", "hardened").changes == []


@pytest.mark.parametrize(("before", "after", "kind"), [
    (Status.MISCONFIGURATION, Status.PASSED, "fixed"),
    (Status.PASSED, Status.POTENTIAL_WEAKNESS, "regressed"),
    (Status.INCONCLUSIVE, Status.PASSED, "newly_assessed"),
    (Status.NOT_APPLICABLE, Status.MISCONFIGURATION, "newly_assessed"),
    (None, Status.PASSED, "newly_assessed"),
    (Status.POTENTIAL_WEAKNESS, Status.INCONCLUSIVE, "no_longer_assessed"),
    (Status.PASSED, Status.INFORMATIONAL, "no_longer_assessed"),
    (Status.PASSED, None, "no_longer_assessed"),
    (Status.MISCONFIGURATION, Status.POTENTIAL_WEAKNESS, "other"),
    (Status.INCONCLUSIVE, Status.NOT_APPLICABLE, "other"),
    (None, Status.INFORMATIONAL, "other"),
])
def test_comparison_classifies_transitions_by_evidence(before, after, kind):
    report = run_scan("hardened")
    finding = report.findings[0]
    baseline = replace(report, findings=[] if before is None else [replace(finding, status=before)])
    follow_up = replace(report, findings=[] if after is None else [replace(finding, status=after)])

    change, = compare_reports(baseline, follow_up).changes

    assert (change.before_status, change.after_status, change.kind) == (before, after, kind)


def test_comparison_keeps_unequal_applicability_and_coverage():
    result = compare_scans("incomplete", "hardened")
    assert result.before.score.assessed == 0
    assert result.after.score.assessed == result.after.score.total
    assert result.before.score.total != result.after.score.total
    assert all(change.kind in {"newly_assessed", "other"} for change in result.changes)


def test_scenario_selection_does_not_accept_or_echo_a_url():
    with pytest.raises(UnknownScenario, match=r"^Choose a scenario from the fixture catalog\.$"):
        run_scan("https://private-observation.example/path?example=secret")

"""Tests for scoring and incomplete findings."""

from scanner.models import AssessmentStatus as Status
from scanner.models import Finding, Severity
from scanner.scoring import Score, score_findings


def _finding(status: Status) -> Finding:
    return Finding("example", "test", "Example", "Example", Severity.INFO, status, "Evidence", None, "")


def test_inconclusive_checks_reduce_coverage_and_limit_the_score():
    findings = [
        _finding(Status.PASSED), _finding(Status.POTENTIAL_WEAKNESS),
        _finding(Status.INCONCLUSIVE), _finding(Status.NOT_APPLICABLE),
        _finding(Status.INFORMATIONAL),
    ]
    assert score_findings(findings) == Score(value=33, assessed=2, total=3, coverage=67)


def test_all_inconclusive_checks_have_no_numeric_score():
    assert score_findings([_finding(Status.INCONCLUSIVE)]) == Score(None, 0, 1, 0)

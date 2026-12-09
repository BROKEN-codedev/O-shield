"""Score check outcomes without rewarding missing observations."""

from collections.abc import Sequence
from dataclasses import dataclass

from scanner.models import AssessmentStatus as Status
from scanner.models import Finding

ASSESSED_STATUSES = frozenset({Status.PASSED, Status.POTENTIAL_WEAKNESS, Status.MISCONFIGURATION})


@dataclass(frozen=True, slots=True)
class Score:
    value: int | None
    assessed: int
    total: int
    coverage: int


def score_findings(findings: Sequence[Finding]) -> Score:
    """Score the share of applicable checks passed and expose assessment coverage."""
    applicable = [
        finding for finding in findings
        if finding.status not in {Status.INFORMATIONAL, Status.NOT_APPLICABLE}
    ]
    total = len(applicable)
    assessed = sum(finding.status in ASSESSED_STATUSES for finding in applicable)
    if not assessed:
        return Score(value=None, assessed=0, total=total, coverage=0)

    passed = sum(finding.status == Status.PASSED for finding in applicable)
    return Score(
        value=round(100 * passed / total),
        assessed=assessed,
        total=total,
        coverage=round(100 * assessed / total),
    )

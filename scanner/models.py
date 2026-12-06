"""Structured results shared by O-Shield's security checks."""

from dataclasses import dataclass
from enum import StrEnum


class AssessmentStatus(StrEnum):
    MISCONFIGURATION = "misconfiguration"
    POTENTIAL_WEAKNESS = "potential_weakness"
    INFORMATIONAL = "informational"
    PASSED = "passed"
    NOT_APPLICABLE = "not_applicable"
    INCONCLUSIVE = "inconclusive"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass(frozen=True, slots=True)
class Finding:
    """Assessment of one check, with evidence safe to include in a report."""

    id: str
    category: str
    title: str
    description: str
    severity: Severity
    status: AssessmentStatus
    evidence: str
    remediation: str | None
    reference: str

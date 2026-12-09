"""Run offline checks and assemble redacted, deterministic reports."""

from dataclasses import dataclass, replace
from typing import Literal

from scanner.cookies import analyze_cookies
from scanner.cors import analyze_cors
from scanner.fixtures import SCENARIOS, ScenarioSummary
from scanner.headers import analyze_headers
from scanner.https import analyze_https
from scanner.models import AssessmentStatus, Finding, Severity
from scanner.network import Observation
from scanner.scoring import ASSESSED_STATUSES, Score, score_findings
from scanner.tls import analyze_tls
from scanner.validators import require_scenario

ReportSchemaVersion = Literal["1.0"]
ChangeKind = Literal["fixed", "regressed", "newly_assessed", "no_longer_assessed", "other"]
REPORT_SCHEMA_VERSION: ReportSchemaVersion = "1.0"
_ISSUE_STATUSES = {AssessmentStatus.POTENTIAL_WEAKNESS, AssessmentStatus.MISCONFIGURATION}


@dataclass(frozen=True, slots=True)
class ScanReport:
    scenario: ScenarioSummary
    observation_mode: Literal["fixture", "local-file"]
    score: Score
    findings: list[Finding]
    observed_at: str
    schema_version: ReportSchemaVersion = REPORT_SCHEMA_VERSION


@dataclass(frozen=True, slots=True)
class FindingChange:
    id: str
    title: str
    before_status: AssessmentStatus | None
    after_status: AssessmentStatus | None
    kind: ChangeKind


@dataclass(frozen=True, slots=True)
class ComparisonReport:
    before: ScanReport
    after: ScanReport
    changes: list[FindingChange]
    schema_version: ReportSchemaVersion = REPORT_SCHEMA_VERSION


def list_scenarios() -> list[ScenarioSummary]:
    return [scenario.summary for scenario in SCENARIOS.values()]


def run_scan(scenario_id: str) -> ScanReport:
    """Analyze a catalog fixture and return findings without raw observations."""
    scenario = require_scenario(scenario_id, SCENARIOS)
    return analyze_observation(scenario.observation, scenario.summary, mode="fixture")


def analyze_observation(
    observation: Observation,
    summary: ScenarioSummary,
    *,
    mode: Literal["fixture", "local-file"],
) -> ScanReport:
    """Evaluate supplied metadata without opening any network connection."""
    headers = analyze_headers(observation.headers or (), scheme=observation.response_scheme)
    if observation.headers is None:
        headers = [
            finding if finding.status == AssessmentStatus.NOT_APPLICABLE else replace(
                finding, status=AssessmentStatus.INCONCLUSIVE, severity=Severity.INFO,
                evidence="Response headers were unavailable in this observation.",
            )
            for finding in headers
        ]
    cookies = None if observation.headers is None else [
        value for name, value in observation.headers if name.lower() == "set-cookie"
    ]
    certificate_verified = observation.tls_verified
    if certificate_verified is None:
        certificate_verified = observation.https_outcome.certificate_verified
    findings = [
        *headers,
        *analyze_https(
            https_outcome=observation.https_outcome,
            http_status=observation.http_status,
            redirect_scheme=observation.redirect_scheme,
            redirect_same_host=observation.redirect_same_host,
        ),
        *analyze_tls(
            verified=certificate_verified,
            expires_at=observation.certificate_expires_at,
            checked_at=observation.checked_at,
            version=observation.tls_version,
            cipher=observation.cipher,
        ),
        *analyze_cookies(cookies, scheme=observation.response_scheme),
        *analyze_cors(observation.headers),
    ]
    return ScanReport(summary, mode, score_findings(findings), findings, observation.checked_at.isoformat())


def compare_scans(before_id: str, after_id: str) -> ComparisonReport:
    """Run and compare two fixtures from the built-in catalog."""
    return compare_reports(run_scan(before_id), run_scan(after_id))


def compare_reports(before: ScanReport, after: ScanReport) -> ComparisonReport:
    """Compare check statuses by stable ID and preserve both original reports."""
    before_by_id = {finding.id: finding for finding in before.findings}
    after_by_id = {finding.id: finding for finding in after.findings}
    changes = []
    for finding_id in dict.fromkeys((*before_by_id, *after_by_id)):
        prior = before_by_id.get(finding_id)
        current = after_by_id.get(finding_id)
        before_status = prior.status if prior else None
        after_status = current.status if current else None
        if before_status == after_status:
            continue
        title = current.title if current else before_by_id[finding_id].title
        changes.append(FindingChange(
            finding_id, title, before_status, after_status, _change_kind(before_status, after_status),
        ))
    return ComparisonReport(before, after, changes)


def _change_kind(before: AssessmentStatus | None, after: AssessmentStatus | None) -> ChangeKind:
    if before in _ISSUE_STATUSES and after == AssessmentStatus.PASSED:
        return "fixed"
    if before == AssessmentStatus.PASSED and after in _ISSUE_STATUSES:
        return "regressed"
    if before not in ASSESSED_STATUSES and after in ASSESSED_STATUSES:
        return "newly_assessed"
    if before in ASSESSED_STATUSES and after not in ASSESSED_STATUSES:
        return "no_longer_assessed"
    return "other"

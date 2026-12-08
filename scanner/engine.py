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
from scanner.scoring import Score, score_findings
from scanner.tls import analyze_tls
from scanner.validators import require_scenario


@dataclass(frozen=True, slots=True)
class ScanReport:
    scenario: ScenarioSummary
    observation_mode: Literal["fixture", "local-file"]
    score: Score
    findings: list[Finding]


@dataclass(frozen=True, slots=True)
class FindingChange:
    id: str
    title: str
    before_status: AssessmentStatus
    after_status: AssessmentStatus


@dataclass(frozen=True, slots=True)
class ComparisonReport:
    before: ScanReport
    after: ScanReport
    changes: list[FindingChange]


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
    return ScanReport(summary, mode, score_findings(findings), findings)


def compare_scans(before_id: str, after_id: str) -> ComparisonReport:
    """Compare the check statuses from two fixture runs by stable finding ID."""
    before = run_scan(before_id)
    after = run_scan(after_id)
    before_by_id = {finding.id: finding for finding in before.findings}
    changes = [
        FindingChange(finding.id, finding.title, prior.status, finding.status)
        for finding in after.findings
        if (prior := before_by_id.get(finding.id)) is not None and prior.status != finding.status
    ]
    return ComparisonReport(before, after, changes)

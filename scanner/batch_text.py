"""Human-readable output for offline batch comparisons."""

from typing import Literal

from scanner.batch import BatchReport, EndpointResult, REASON_MESSAGES
from scanner.engine import ChangeKind
from scanner.models import AssessmentStatus, Finding

_CHANGE_LABELS = {
    "regressed": "regressed",
    "no_longer_assessed": "lost evidence",
    "fixed": "fixed",
    "newly_assessed": "newly assessed",
    "other": "other change",
    "unassessed": "unassessed",
}


def _endpoint_priority(endpoint: EndpointResult) -> int:
    if any(change.kind == "regressed" for change in endpoint.changes):
        return 0
    if endpoint.after is None:
        return 1
    if any(change.kind == "no_longer_assessed" for change in endpoint.changes) or any(
        finding.status == AssessmentStatus.INCONCLUSIVE for finding in endpoint.after.findings
    ):
        return 2
    return 3


def _finding_lines(
    kind: ChangeKind | Literal["unassessed"], title: str, before: Finding | None, after: Finding | None,
) -> list[str]:
    before_status = before.status if before else "not in report"
    after_status = after.status if after else "not in report"
    lines = [f"  {_CHANGE_LABELS[kind]}: {title} ({before_status} -> {after_status})"]
    if before:
        lines.append(f"    Before evidence: {before.evidence}")
    elif kind == "newly_assessed":
        lines.append("    Before evidence: No finding was recorded for this check.")
    if after:
        lines.append(f"    After evidence: {after.evidence}")
        if after.remediation:
            lines.append(f"    Next step: {after.remediation}")
        elif kind == "fixed" and before and before.remediation:
            lines.append(f"    Keep it: {before.remediation}")
    if kind == "newly_assessed" and (before is None or before.status == AssessmentStatus.INCONCLUSIVE):
        lines.append("    Capture tip: Record the same inputs for this check in both captures.")
    return lines


def _endpoint_lines(endpoint: EndpointResult) -> list[str]:
    if endpoint.reason is not None:
        return [f"{endpoint.label} — not compared ({REASON_MESSAGES[endpoint.reason]})"]

    assert endpoint.before is not None and endpoint.after is not None
    lines = [f"{endpoint.label} — compared"]
    for name, capture in (("Before", endpoint.before), ("After", endpoint.after)):
        coverage = capture.coverage
        lines.append(
            f"  {name} coverage: {coverage.assessed}/{coverage.applicable} "
            f"applicable checks assessed ({coverage.percent}%) at {capture.observed_at}"
        )

    before = {finding.id: finding for finding in endpoint.before.findings}
    after = {finding.id: finding for finding in endpoint.after.findings}
    changed_ids = {change.id for change in endpoint.changes}
    priority, remaining = [], []
    for change in sorted(endpoint.changes, key=lambda item: item.kind != "regressed"):
        finding = after.get(change.id)
        important = change.kind in {"regressed", "no_longer_assessed"} or (
            finding is not None and finding.status == AssessmentStatus.INCONCLUSIVE
        )
        destination = priority if important else remaining
        destination.extend(_finding_lines(
            change.kind, change.title, before.get(change.id), finding,
        ))
    lines.extend(priority)
    for finding in endpoint.after.findings:
        if finding.status == AssessmentStatus.INCONCLUSIVE and finding.id not in changed_ids:
            lines.extend(_finding_lines("unassessed", finding.title, before.get(finding.id), finding))
    lines.extend(remaining)
    if not endpoint.changes:
        lines.append("  No finding status changed.")
    return lines


def format_batch(report: BatchReport) -> str:
    """Show regressions and evidence gaps first, preserving order within ties."""
    totals = report.totals
    lines = [
        "Offline endpoint comparison",
        f"Compared {totals.compared}/{totals.endpoints} endpoints. Not compared: {totals.not_compared}.",
        f"Regressed: {totals.regressed} | Lost evidence: {totals.no_longer_assessed} | "
        f"Fixed: {totals.fixed} | Newly assessed: {totals.newly_assessed} | Other: {totals.other}",
        "These results describe the supplied observations. Next steps are suggested actions.",
    ]
    for endpoint in sorted(report.endpoints, key=_endpoint_priority):
        lines.append("")
        lines.extend(_endpoint_lines(endpoint))
    return "\n".join(lines)

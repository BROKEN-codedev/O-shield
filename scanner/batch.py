"""Bounded, offline comparisons of explicitly paired saved captures."""

import json
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from scanner.engine import FindingChange, ScanReport
from scanner.models import Finding
from scanner.observations import InvalidObservation, compare_observation_files, read_bounded_file

_MAX_MANIFEST_BYTES = 64 * 1024
_MAX_ENDPOINTS = 32
_MAX_PATH_LENGTH = 1024
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://")
REASON_MESSAGES = {
    "missing_file": "a capture file is missing",
    "unreadable_file": "a capture file could not be read",
    "nonregular_file": "a capture path does not reference a regular file",
    "file_too_large": "a capture exceeds 64 KiB",
    "invalid_capture": "a capture is invalid or unsupported",
    "reversed_capture_order": "capture order is reversed",
}


class InvalidManifest(ValueError):
    """The batch manifest could not be read or validated."""


@dataclass(frozen=True, slots=True)
class ManifestEntry:
    label: str
    before: Path
    after: Path


@dataclass(frozen=True, slots=True)
class Coverage:
    assessed: int
    applicable: int
    percent: int


@dataclass(frozen=True, slots=True)
class CaptureResult:
    observed_at: str
    coverage: Coverage
    findings: list[Finding]


@dataclass(frozen=True, slots=True)
class EndpointResult:
    label: str
    status: Literal["compared", "not_compared"]
    reason: str | None
    before: CaptureResult | None
    after: CaptureResult | None
    changes: list[FindingChange]


@dataclass(frozen=True, slots=True)
class BatchTotals:
    endpoints: int
    compared: int
    not_compared: int
    fixed: int
    regressed: int
    newly_assessed: int
    no_longer_assessed: int
    other: int


@dataclass(frozen=True, slots=True)
class BatchReport:
    run_status: Literal["complete", "incomplete"]
    totals: BatchTotals
    endpoints: list[EndpointResult]
    schema_version: Literal["1.0"] = "1.0"


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise InvalidManifest
        result[key] = value
    return result


def _is_local_path(value: str) -> bool:
    if value[:2].replace("\\", "/") == "//":
        return False
    path = Path(value)
    return not path.anchor or path.is_absolute()


def _capture_path(directory: Path, value: object) -> Path:
    if (
        not isinstance(value, str) or not 1 <= len(value) <= _MAX_PATH_LENGTH
        or not value.strip() or not value.isprintable()
        or _URL.match(value) or not _is_local_path(value)
    ):
        raise InvalidManifest
    return directory / value


def _load_manifest(path: Path) -> list[ManifestEntry]:
    if not _is_local_path(str(path)):
        raise InvalidManifest
    try:
        payload = read_bounded_file(path, _MAX_MANIFEST_BYTES)
        root = json.loads(payload.decode("utf-8"), object_pairs_hook=_unique_object)
    except (ValueError, RecursionError):
        raise InvalidManifest from None
    if not isinstance(root, dict) or root.keys() != {"endpoints"}:
        raise InvalidManifest
    entries = root["endpoints"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= _MAX_ENDPOINTS:
        raise InvalidManifest

    labels: set[str] = set()
    result: list[ManifestEntry] = []
    for entry in entries:
        if not isinstance(entry, dict) or entry.keys() != {"label", "before", "after"}:
            raise InvalidManifest
        label = entry["label"]
        if not isinstance(label, str) or not _LABEL.fullmatch(label) or label.lower() in labels:
            raise InvalidManifest
        labels.add(label.lower())
        result.append(ManifestEntry(
            label, _capture_path(path.parent, entry["before"]), _capture_path(path.parent, entry["after"]),
        ))
    return result


def _capture_result(report: ScanReport) -> CaptureResult:
    score = report.score
    return CaptureResult(report.observed_at, Coverage(score.assessed, score.total, score.coverage), report.findings)


def _compare_endpoint(entry: ManifestEntry) -> EndpointResult:
    try:
        comparison = compare_observation_files(entry.before, entry.after)
    except InvalidObservation as error:
        return EndpointResult(entry.label, "not_compared", error.reason, None, None, [])
    return EndpointResult(
        entry.label, "compared", None, _capture_result(comparison.before),
        _capture_result(comparison.after), comparison.changes,
    )


def compare_batch(path: Path) -> BatchReport:
    """Validate all manifest entries before opening any paired capture."""
    endpoints = [_compare_endpoint(entry) for entry in _load_manifest(path)]
    compared = sum(endpoint.status == "compared" for endpoint in endpoints)
    not_compared = len(endpoints) - compared
    changes = Counter(change.kind for endpoint in endpoints for change in endpoint.changes)
    return BatchReport(
        "incomplete" if not_compared else "complete",
        BatchTotals(
            len(endpoints), compared, not_compared,
            changes["fixed"], changes["regressed"], changes["newly_assessed"],
            changes["no_longer_assessed"], changes["other"],
        ),
        endpoints,
    )

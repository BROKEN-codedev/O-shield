"""Load bounded local observation files for the offline CLI."""

import os
import stat
from datetime import datetime
from pathlib import Path
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints

from scanner.engine import ComparisonReport, ScanReport, analyze_observation, compare_reports
from scanner.fixtures import ScenarioSummary
from scanner.https import HttpsOutcome
from scanner.network import Observation


class InvalidObservation(ValueError):
    """The supplied local data cannot be used, with a path-free reason ID."""

    def __init__(self, message: str, *, reason: str = "invalid_capture") -> None:
        super().__init__(message)
        self.reason = reason


class ReversedCaptureOrder(InvalidObservation):
    """The follow-up observation predates the baseline."""

    def __init__(self) -> None:
        super().__init__(
            "AFTER must be captured at or after BEFORE. Check the capture order.",
            reason="reversed_capture_order",
        )


_MAX_BYTES = 64 * 1024
_HeaderName = Annotated[str, StringConstraints(
    min_length=1, max_length=128, pattern=r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$",
)]
_HeaderValue = Annotated[str, StringConstraints(max_length=8192, pattern=r"^[^\r\n\x00]*$")]
_Headers = Annotated[tuple[tuple[_HeaderName, _HeaderValue], ...], Field(max_length=100)]
_ShortLabel = Annotated[str, StringConstraints(min_length=1, max_length=128)]
_HttpStatus = Annotated[int, Field(ge=100, le=599)]
_SUMMARY = ScenarioSummary(
    "local-observation", "Local observation", "Analysis of supplied response metadata.",
)


class _ObservationInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    checked_at: AwareDatetime
    https_outcome: HttpsOutcome
    http_status: _HttpStatus | None = None
    redirect_scheme: Literal["http", "https"] | None = None
    redirect_same_host: bool | None = None
    response_scheme: Literal["http", "https"] | None = None
    headers: _Headers | None = None
    tls_verified: bool | None = None
    certificate_expires_at: AwareDatetime | None = None
    tls_version: _ShortLabel | None = None
    cipher: _ShortLabel | None = None


def _open_nonblocking(path: str, flags: int) -> int:
    # A path could change after stat. Nonblocking open prevents a replaced FIFO
    # from hanging the process while the descriptor is checked.
    return os.open(path, flags | getattr(os, "O_NONBLOCK", 0))


def read_bounded_file(path: Path, limit: int) -> bytes:
    """Read at most limit + 1 bytes from a regular local file."""
    unreadable = "Choose a readable local observation file."
    try:
        if not stat.S_ISREG(path.stat().st_mode):
            raise InvalidObservation(unreadable, reason="nonregular_file")
        with open(path, "rb", opener=_open_nonblocking) as source:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise InvalidObservation(unreadable, reason="nonregular_file")
            payload = source.read(limit + 1)
    except FileNotFoundError:
        raise InvalidObservation(unreadable, reason="missing_file") from None
    except OSError:
        raise InvalidObservation(unreadable, reason="unreadable_file") from None

    if len(payload) > limit:
        raise InvalidObservation("The observation file exceeds its size limit.", reason="file_too_large")
    return payload


def scan_file(path: Path) -> ScanReport:
    """Analyze a JSON file locally and keep its path and raw values out of reports."""
    try:
        payload = read_bounded_file(path, _MAX_BYTES)
    except InvalidObservation as error:
        if error.reason == "file_too_large":
            raise InvalidObservation("The observation file exceeds 64 KiB.", reason=error.reason) from None
        raise
    try:
        data = _ObservationInput.model_validate_json(payload)
        observation = Observation(**data.model_dump())
    except ValueError:
        raise InvalidObservation("The observation file does not match the expected schema.") from None
    return analyze_observation(observation, _SUMMARY, mode="local-file")


def compare_observation_files(before_path: Path, after_path: Path) -> ComparisonReport:
    """Analyze two local captures according to the single-pair CLI rules."""
    before = scan_file(before_path)
    after = scan_file(after_path)
    if datetime.fromisoformat(after.observed_at) < datetime.fromisoformat(before.observed_at):
        raise ReversedCaptureOrder()
    return compare_reports(before, after)

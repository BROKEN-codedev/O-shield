"""Load bounded local observation files for the offline CLI."""

from pathlib import Path
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints

from scanner.engine import ScanReport, analyze_observation
from scanner.fixtures import ScenarioSummary
from scanner.https import HttpsOutcome
from scanner.network import Observation


class InvalidObservation(ValueError):
    """The local observation cannot be read or does not match the schema."""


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


def scan_file(path: Path) -> ScanReport:
    """Analyze a JSON file locally and keep its path and raw values out of reports."""
    try:
        if not path.is_file():
            raise InvalidObservation("Choose a readable local observation file.")
        with path.open("rb") as source:
            payload = source.read(_MAX_BYTES + 1)
    except OSError:
        raise InvalidObservation("Choose a readable local observation file.") from None

    if len(payload) > _MAX_BYTES:
        raise InvalidObservation("The observation file exceeds 64 KiB.")
    try:
        data = _ObservationInput.model_validate_json(payload)
        observation = Observation(**data.model_dump())
    except ValueError:
        raise InvalidObservation("The observation file does not match the expected schema.") from None
    return analyze_observation(observation, _SUMMARY, mode="local-file")

"""Scan and rescan endpoints."""

from fastapi import APIRouter

from api.schemas import ComparisonRequest, ErrorResponse, ScanRequest
from scanner.engine import (
    ComparisonReport,
    ScanReport,
    ScenarioSummary,
    compare_scans,
    list_scenarios,
    run_scan,
)

router = APIRouter(prefix="/api")
_INPUT_ERRORS = {
    408: {"model": ErrorResponse, "description": "Fixture request body exceeded its read deadline"},
    404: {"model": ErrorResponse, "description": "Unknown fixture scenario"},
    413: {"model": ErrorResponse, "description": "Fixture request body exceeds 4 KiB"},
    415: {"model": ErrorResponse, "description": "Fixture request requires application/json"},
    422: {"model": ErrorResponse, "description": "Invalid fixture request"},
    429: {
        "model": ErrorResponse,
        "description": "Fixture request budget exceeded",
        "headers": {"Retry-After": {"schema": {"type": "integer"}, "description": "Wait in seconds"}},
    },
}


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "observation_mode": "fixture"}


@router.get("/scenarios")
def scenarios() -> list[ScenarioSummary]:
    """List the preset scenarios available to the dashboard and API."""
    return list_scenarios()


@router.post("/scans", responses=_INPUT_ERRORS)
def scan(request: ScanRequest) -> ScanReport:
    """Analyze one fixture identified by its catalog ID."""
    return run_scan(request.scenario_id)


@router.post("/comparisons", responses=_INPUT_ERRORS)
def compare(request: ComparisonRequest) -> ComparisonReport:
    """Compare findings from two fixture IDs."""
    return compare_scans(request.before_id, request.after_id)

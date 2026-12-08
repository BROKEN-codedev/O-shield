"""API request and response schemas."""

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

ScenarioId = Annotated[str, Field(min_length=1, max_length=128)]


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    scenario_id: ScenarioId


class ComparisonRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    before_id: ScenarioId
    after_id: ScenarioId


class ErrorResponse(BaseModel):
    detail: str

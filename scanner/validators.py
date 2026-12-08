"""Resolve selections against the offline scenario catalog."""

from collections.abc import Mapping
from typing import TypeVar


class UnknownScenario(ValueError):
    """A selection is outside the supported scenario catalog."""


_Scenario = TypeVar("_Scenario")


def require_scenario(scenario_id: str, catalog: Mapping[str, _Scenario]) -> _Scenario:
    """Return an exact catalog match with a fixed message on failure."""
    try:
        return catalog[scenario_id]
    except KeyError:
        raise UnknownScenario("Choose a scenario from the fixture catalog.") from None

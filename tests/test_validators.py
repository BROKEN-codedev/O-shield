"""Tests for target and destination policy."""

import pytest

from scanner.validators import UnknownScenario, require_scenario


@pytest.mark.parametrize("value", ["HARDENED", "hardened ", "https://hardened.example"])
def test_scenario_catalog_requires_an_exact_id(value):
    with pytest.raises(UnknownScenario):
        require_scenario(value, {"hardened": "fixture"})

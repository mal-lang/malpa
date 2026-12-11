
from __future__ import annotations

from typing import Any, Mapping

from malpa.patterns import PatternAnalyzer, PatternDefinition, PatternScope, PatternStatus


class FakeRepository:
    def __init__(self) -> None:
        self.queries: list[str] = []
        self.responses: dict[str, list[dict[str, Any]]] = {}

    def run_cypher(self, query: str, *, parameters: Mapping[str, Any] | None = None):
        del parameters
        self.queries.append(query)
        return self.responses.get(query, [{"value": 1}])


def _pattern(pattern_id: str, scope: PatternScope, mitigation: str | None = "RETURN 1") -> PatternDefinition:
    return PatternDefinition(
        pattern_id=pattern_id,
        description=pattern_id,
        scope=scope,
        bad_pattern="RETURN 1",
        incomplete_aliases=(),
        mitigation=mitigation,
    )


def test_asset_and_simulation_patterns_are_separated() -> None:
    repository = FakeRepository()
    analyzer = PatternAnalyzer(repository)
    patterns = {
        "asset": _pattern("asset", PatternScope.ASSET),
        "simulation": _pattern("simulation", PatternScope.SIMULATION),
    }
    asset_result = analyzer.analyze_asset_patterns(patterns)
    assert asset_result["asset"].status is PatternStatus.POSITIVE
    simulation_result = analyzer.analyze_simulation_patterns(
        patterns, simulation_index=1, total_simulations=2
    )
    assert simulation_result["simulation"].status is PatternStatus.POSITIVE


def test_empty_mitigation_is_skipped() -> None:
    repository = FakeRepository()
    analyzer = PatternAnalyzer(repository)
    patterns = {"asset": _pattern("asset", PatternScope.ASSET, mitigation=None)}
    result = analyzer.apply_asset_mitigations(
        patterns, selected_pattern_ids={"asset"}, matched_pattern_ids={"asset"}
    )
    assert result == {}
    assert repository.queries == []


def test_mitigation_requires_positive_match() -> None:
    repository = FakeRepository()
    analyzer = PatternAnalyzer(repository)
    patterns = {"asset": _pattern("asset", PatternScope.ASSET)}
    result = analyzer.apply_asset_mitigations(
        patterns, selected_pattern_ids={"asset"}, matched_pattern_ids=set()
    )
    assert result == {}
    assert repository.queries == []

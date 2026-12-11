
from __future__ import annotations

from typing import Any, Mapping

from malpa.patterns import (
    PatternAnalyzer,
    PatternDefinition,
    PatternScope,
    PatternStatus,
    build_incomplete_queries,
    extract_incomplete_aliases,
)


class FakeRepository:
    def __init__(self, responses: dict[str, list[dict[str, Any]]]) -> None:
        self.responses = responses
        self.queries: list[str] = []

    def run_cypher(self, query: str, *, parameters: Mapping[str, Any] | None = None):
        del parameters
        self.queries.append(query)
        return self.responses.get(query, [])


PATTERN = """MATCH p1 = (a:Application)-[:rel]->(b:Application)
MATCH p2p1 = (step1:Application)
WHERE step1.graph_type = 'simulation'
MATCH p2p2 = (step2:Application)
WHERE step2.graph_type = 'simulation'
MATCH p2 = (step1)-[*1..]->(step2)
WITH p1, p2
ORDER BY length(p2)
LIMIT 1
RETURN p1, p2"""


def make_pattern() -> PatternDefinition:
    return PatternDefinition(
        pattern_id="example",
        description="example",
        scope=PatternScope.SIMULATION,
        bad_pattern=PATTERN,
        incomplete_aliases=extract_incomplete_aliases(PATTERN),
        mitigation=None,
    )


def test_incomplete_aliases_are_inferred() -> None:
    assert extract_incomplete_aliases(PATTERN) == ("p2p1", "p2p2")


def test_incomplete_queries_are_built_without_full_path() -> None:
    queries = dict(build_incomplete_queries(PATTERN))
    assert "RETURN p2p1" in queries["p2p1"]
    assert "MATCH p2 =" not in queries["p2p1"]
    assert "RETURN p2p2" in queries["p2p2"]
    assert "MATCH p2p1" not in queries["p2p2"]
    assert "MATCH p2 =" not in queries["p2p2"]


def test_full_match_is_positive_and_skips_incomplete_checks() -> None:
    repo = FakeRepository({PATTERN: [{"value": 1}]})
    result = PatternAnalyzer(repo).analyze_simulation_patterns(
        {"example": make_pattern()}, simulation_index=1, total_simulations=1
    )["example"]
    assert result.status is PatternStatus.POSITIVE
    assert repo.queries == [PATTERN]


def test_all_incomplete_checkpoints_without_full_path_is_negative() -> None:
    pattern = make_pattern()
    incomplete_queries = dict(build_incomplete_queries(PATTERN))
    repo = FakeRepository({
        PATTERN: [],
        incomplete_queries["p2p1"]: [{"value": 1}],
        incomplete_queries["p2p2"]: [{"value": 1}],
    })
    result = PatternAnalyzer(repo).analyze_simulation_patterns(
        {"example": pattern}, simulation_index=1, total_simulations=1
    )["example"]
    assert result.status is PatternStatus.NEGATIVE


def test_some_incomplete_checkpoints_is_incomplete() -> None:
    pattern = make_pattern()
    incomplete_queries = dict(build_incomplete_queries(PATTERN))
    repo = FakeRepository({
        PATTERN: [],
        incomplete_queries["p2p1"]: [{"value": 1}],
        incomplete_queries["p2p2"]: [],
    })
    result = PatternAnalyzer(repo).analyze_simulation_patterns(
        {"example": pattern}, simulation_index=1, total_simulations=1
    )["example"]
    assert result.status is PatternStatus.INCOMPLETE


def test_no_incomplete_checkpoints_is_no_match() -> None:
    pattern = make_pattern()
    incomplete_queries = dict(build_incomplete_queries(PATTERN))
    repo = FakeRepository({
        PATTERN: [],
        incomplete_queries["p2p1"]: [],
        incomplete_queries["p2p2"]: [],
    })
    result = PatternAnalyzer(repo).analyze_simulation_patterns(
        {"example": pattern}, simulation_index=1, total_simulations=1
    )["example"]
    assert result.status is PatternStatus.NO_MATCH

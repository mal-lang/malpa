
from __future__ import annotations

import json
from pathlib import Path

from malpa.metrics import SimulationMetrics
from malpa.patterns import PatternAnalysisResult, PatternDefinition, PatternScope, PatternStatus
from malpa.reporting import build_report, load_report, write_report


def _patterns() -> dict[str, PatternDefinition]:
    return {
        "asset-pattern": PatternDefinition(
            pattern_id="asset-pattern",
            description="Asset description",
            scope=PatternScope.ASSET,
            bad_pattern="RETURN 1",
            incomplete_aliases=(),
            mitigation=None,
        ),
        "simulation-pattern": PatternDefinition(
            pattern_id="simulation-pattern",
            description="Simulation description",
            scope=PatternScope.SIMULATION,
            bad_pattern="RETURN 1",
            incomplete_aliases=("p2p1", "p2p2"),
            mitigation="RETURN 1",
        ),
    }


def _metrics() -> SimulationMetrics:
    return SimulationMetrics(
        simulations=10,
        positive_match_count={"simulation-pattern": 2},
        negative_match_count={"simulation-pattern": 3},
        incomplete_match_count={"simulation-pattern": 3},
        no_match_count={"simulation-pattern": 2},
        simulation_mitigation_count={},
        path_lengths={"simulation-pattern": [3, 5, 4, 6]},
        representative_matches={"simulation-pattern": None},
    )


def test_build_report_contains_threshold_and_quality_metrics() -> None:
    report = build_report(
        patterns=_patterns(),
        asset_results={
            "asset-pattern": PatternAnalysisResult(
                pattern_id="asset-pattern",
                status=PatternStatus.POSITIVE,
                full_match_count=2,
                incomplete=False,
                representative_match=None,
                affected_assets=3,
            )
        },
        asset_mitigation_counts={},
        simulation_metrics=_metrics(),
        selected_mitigations=frozenset(),
    )
    item = report.simulation_patterns[0]
    assert item.positive_matches == 2
    assert item.negative_matches == 3
    assert item.incomplete_matches == 3
    assert item.no_match_matches == 2
    assert item.match_threshold == 0.4
    assert item.decisive_matches == 5
    assert item.decisive_rate == 0.5
    assert item.total_paths == 4
    assert item.average_paths_per_positive_match == 2.0


def test_threshold_is_undefined_without_decisive_matches() -> None:
    metrics = SimulationMetrics(
        simulations=10,
        positive_match_count={},
        negative_match_count={},
        incomplete_match_count={"simulation-pattern": 5},
        no_match_count={"simulation-pattern": 5},
        simulation_mitigation_count={},
        path_lengths={},
        representative_matches={"simulation-pattern": None},
    )
    report = build_report(
        patterns=_patterns(), asset_results={}, asset_mitigation_counts={},
        simulation_metrics=metrics, selected_mitigations=frozenset()
    )
    assert report.simulation_patterns[0].match_threshold is None


def test_write_report_supports_text_and_json(tmp_path: Path) -> None:
    report = build_report(
        patterns=_patterns(), asset_results={}, asset_mitigation_counts={},
        simulation_metrics=_metrics(), selected_mitigations=frozenset()
    )
    text_path = write_report(report, tmp_path / "report.txt")
    json_path = write_report(report, tmp_path / "report.json")
    text = text_path.read_text(encoding="utf-8")
    assert "Threshold" in text
    assert "Positive" in text
    assert "Negative" in text
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["simulations"] == 10


def test_load_report_reads_json(tmp_path: Path) -> None:
    report = build_report(
        patterns=_patterns(), asset_results={}, asset_mitigation_counts={},
        simulation_metrics=_metrics(), selected_mitigations=frozenset()
    )
    path = write_report(report, tmp_path / "baseline.json")
    loaded = load_report(path)
    assert loaded.simulations == 10
    assert loaded.simulation_patterns[0].match_threshold == 0.4

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Mapping

from .metrics import SimulationMetrics
from .patterns import PatternAnalysisResult, PatternDefinition, PatternScope, PatternStatus


@dataclass(frozen=True, slots=True)
class AssetPatternReport:
    pattern_id: str
    description: str
    status: PatternStatus
    match_count: int
    affected_assets: int


@dataclass(frozen=True, slots=True)
class SimulationPatternReport:
    pattern_id: str
    description: str
    positive_matches: int
    negative_matches: int
    incomplete_matches: int
    no_match_matches: int
    positive_rate: float
    negative_rate: float
    incomplete_rate: float
    no_match_rate: float
    decisive_matches: int
    decisive_rate: float
    match_threshold: float | None
    total_paths: int
    average_paths_per_positive_match: float
    min_path_length: int | None
    average_path_length: float | None
    max_path_length: int | None


@dataclass(frozen=True, slots=True)
class MitigationReport:
    selected: list[str]
    applied: dict[str, int]
    skipped_without_mitigation: list[str]
    not_found: list[str]


@dataclass(frozen=True, slots=True)
class MitigationComparison:
    pattern_id: str
    baseline_positive_rate: float
    current_positive_rate: float
    absolute_reduction: float
    relative_reduction: float | None


@dataclass(frozen=True, slots=True)
class ExperimentReport:
    simulations: int
    asset_patterns: list[AssetPatternReport]
    simulation_patterns: list[SimulationPatternReport]
    mitigation: MitigationReport
    mitigation_comparison: list[MitigationComparison]


def build_report(
    *,
    patterns: Mapping[str, PatternDefinition],
    asset_results: Mapping[str, PatternAnalysisResult],
    asset_mitigation_counts: Mapping[str, int],
    simulation_metrics: SimulationMetrics,
    selected_mitigations: frozenset[str],
    baseline_report: ExperimentReport | None = None,
) -> ExperimentReport:
    asset_reports = [
        AssetPatternReport(
            pattern_id=pattern_id,
            description=patterns[pattern_id].description,
            status=result.status,
            match_count=result.full_match_count,
            affected_assets=result.affected_assets,
        )
        for pattern_id, result in asset_results.items()
    ]

    simulation_reports: list[SimulationPatternReport] = []
    for pattern_id, pattern in patterns.items():
        if pattern.scope is not PatternScope.SIMULATION:
            continue

        positive = simulation_metrics.positive_match_count.get(pattern_id, 0)
        negative = simulation_metrics.negative_match_count.get(pattern_id, 0)
        incomplete = simulation_metrics.incomplete_match_count.get(pattern_id, 0)
        no_match = simulation_metrics.no_match_count.get(pattern_id, 0)
        simulations = simulation_metrics.simulations
        decisive = positive + negative
        path_lengths = simulation_metrics.path_lengths.get(pattern_id, [])

        simulation_reports.append(
            SimulationPatternReport(
                pattern_id=pattern_id,
                description=pattern.description,
                positive_matches=positive,
                negative_matches=negative,
                incomplete_matches=incomplete,
                no_match_matches=no_match,
                positive_rate=positive / simulations if simulations else 0.0,
                negative_rate=negative / simulations if simulations else 0.0,
                incomplete_rate=incomplete / simulations if simulations else 0.0,
                no_match_rate=no_match / simulations if simulations else 0.0,
                decisive_matches=decisive,
                decisive_rate=decisive / simulations if simulations else 0.0,
                match_threshold=positive / decisive if decisive else None,
                total_paths=len(path_lengths),
                average_paths_per_positive_match=(
                    len(path_lengths) / positive if positive else 0.0
                ),
                min_path_length=min(path_lengths) if path_lengths else None,
                average_path_length=(
                    sum(path_lengths) / len(path_lengths)
                    if path_lengths
                    else None
                ),
                max_path_length=max(path_lengths) if path_lengths else None,
            )
        )

    skipped_without_mitigation = sorted(
        pattern_id
        for pattern_id in selected_mitigations
        if pattern_id in patterns and patterns[pattern_id].mitigation is None
    )
    not_found = sorted(
        pattern_id
        for pattern_id in selected_mitigations
        if (
            pattern_id in asset_results
            and asset_results[pattern_id].status is not PatternStatus.POSITIVE
        )
        or (
            pattern_id not in asset_results
            and simulation_metrics.positive_match_count.get(pattern_id, 0) == 0
        )
    )

    comparison = _build_mitigation_comparison(
        simulation_reports=simulation_reports,
        baseline_report=baseline_report,
    )

    return ExperimentReport(
        simulations=simulation_metrics.simulations,
        asset_patterns=asset_reports,
        simulation_patterns=simulation_reports,
        mitigation=MitigationReport(
            selected=sorted(selected_mitigations),
            applied={
                **dict(asset_mitigation_counts),
                **dict(simulation_metrics.simulation_mitigation_count),
            },
            skipped_without_mitigation=skipped_without_mitigation,
            not_found=not_found,
        ),
        mitigation_comparison=comparison,
    )


def render_text(report: ExperimentReport) -> str:
    lines: list[str] = []
    lines.extend(_header("MALPA EXPERIMENT REPORT", 120))
    lines.append(f"Simulations: {report.simulations}")
    lines.append("")
    lines.extend(_render_asset_patterns(report.asset_patterns))
    lines.extend(_render_simulation_patterns(report.simulation_patterns))
    lines.extend(_render_mitigations(report.mitigation))
    lines.extend(_render_comparison(report.mitigation_comparison))
    return "\n".join(lines).rstrip() + "\n"


def write_report(report: ExperimentReport, path: str | Path) -> Path:
    destination = Path(path).expanduser().resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.suffix.lower() == ".json":
        destination.write_text(json.dumps(asdict(report), indent=2), encoding="utf-8")
    else:
        destination.write_text(render_text(report), encoding="utf-8")
    return destination


def load_report(path: str | Path) -> ExperimentReport:
    source = Path(path).expanduser().resolve()
    if source.suffix.lower() != ".json":
        raise ValueError("Comparison reports must be JSON files")
    payload = json.loads(source.read_text(encoding="utf-8"))
    return ExperimentReport(
        simulations=payload["simulations"],
        asset_patterns=[AssetPatternReport(**item) for item in payload["asset_patterns"]],
        simulation_patterns=[SimulationPatternReport(**item) for item in payload["simulation_patterns"]],
        mitigation=MitigationReport(**payload["mitigation"]),
        mitigation_comparison=[
            MitigationComparison(**item)
            for item in payload.get("mitigation_comparison", [])
        ],
    )


def _render_asset_patterns(patterns: list[AssetPatternReport]) -> list[str]:
    lines = ["ASSET-LEVEL PATTERNS", "--------------------", ""]
    if not patterns:
        lines.extend(("No asset-level patterns configured.", ""))
        return lines
    rows = [("Pattern", "Status", "Matches", "Affected assets")]
    rows.extend(
        (
            item.pattern_id,
            item.status.value,
            str(item.match_count),
            str(item.affected_assets),
        )
        for item in patterns
    )
    lines.extend(_render_table(rows, ("left", "center", "right", "right")))
    lines.append("")
    return lines


def _render_simulation_patterns(
    patterns: list[SimulationPatternReport],
) -> list[str]:
    lines = ["SIMULATION-LEVEL PATTERNS", "-------------------------", ""]
    if not patterns:
        lines.extend(("No simulation-level patterns configured.", ""))
        return lines

    rows = [
        (
            "Pattern",
            "Positive",
            "Negative",
            "Incomplete",
            "No match",
            "Threshold",
            "Decisive",
            "Coverage",
            "Paths",
            "Avg paths/positive",
            "Min",
            "Avg",
            "Max",
        )
    ]
    for item in patterns:
        rows.append(
            (
                item.pattern_id,
                str(item.positive_matches),
                str(item.negative_matches),
                str(item.incomplete_matches),
                str(item.no_match_matches),
                _percent(item.match_threshold),
                str(item.decisive_matches),
                _percent(item.decisive_rate),
                str(item.total_paths),
                _number(item.average_paths_per_positive_match),
                _integer(item.min_path_length),
                _number(item.average_path_length),
                _integer(item.max_path_length),
            )
        )
    lines.extend(
        _render_table(
            rows,
            (
                "left", "right", "right", "right", "right", "right", "right",
                "right", "right", "right", "right", "right", "right",
            ),
        )
    )
    lines.extend(("", "Threshold = positive / (positive + negative).", "Coverage = (positive + negative) / simulations."))
    lines.append("")
    return lines


def _render_mitigations(mitigation: MitigationReport) -> list[str]:
    lines = ["MITIGATIONS", "-----------", ""]
    lines.append(f"Selected: {', '.join(mitigation.selected) if mitigation.selected else 'none'}")
    lines.append("")
    if mitigation.applied:
        lines.append("Applied:")
        for pattern_id in sorted(mitigation.applied):
            lines.append(f"  {pattern_id}: mitigation executed")
        lines.append("")
    if mitigation.skipped_without_mitigation:
        lines.append("Selected but no mitigation defined:")
        lines.extend(f"  {pattern_id}" for pattern_id in mitigation.skipped_without_mitigation)
        lines.append("")
    if mitigation.not_found:
        lines.append("Selected but no positive match was found:")
        lines.extend(f"  {pattern_id}" for pattern_id in mitigation.not_found)
        lines.append("")
    if not mitigation.applied and not mitigation.skipped_without_mitigation and not mitigation.not_found:
        lines.append("No mitigations applied.")
        lines.append("")
    return lines


def _render_comparison(comparisons: list[MitigationComparison]) -> list[str]:
    if not comparisons:
        return []
    rows = [("Pattern", "Baseline positive", "Current positive", "Abs. reduction", "Rel. reduction")]
    for item in comparisons:
        rows.append(
            (
                item.pattern_id,
                _percent(item.baseline_positive_rate),
                _percent(item.current_positive_rate),
                _percent(item.absolute_reduction),
                _percent(item.relative_reduction),
            )
        )
    return [
        "MITIGATION EFFECTIVENESS",
        "------------------------",
        "",
        *_render_table(rows, ("left", "right", "right", "right", "right")),
        "",
    ]


def _build_mitigation_comparison(
    *,
    simulation_reports: list[SimulationPatternReport],
    baseline_report: ExperimentReport | None,
) -> list[MitigationComparison]:
    if baseline_report is None:
        return []
    baseline_rates = {item.pattern_id: item.positive_rate for item in baseline_report.simulation_patterns}
    current_rates = {item.pattern_id: item.positive_rate for item in simulation_reports}
    comparisons: list[MitigationComparison] = []
    for pattern_id in sorted(set(baseline_rates) | set(current_rates)):
        baseline = baseline_rates.get(pattern_id, 0.0)
        current = current_rates.get(pattern_id, 0.0)
        absolute = baseline - current
        relative = absolute / baseline if baseline > 0 else None
        comparisons.append(
            MitigationComparison(
                pattern_id=pattern_id,
                baseline_positive_rate=baseline,
                current_positive_rate=current,
                absolute_reduction=absolute,
                relative_reduction=relative,
            )
        )
    return comparisons


def _header(title: str, width: int) -> list[str]:
    line = "=" * width
    return [line, title.center(width), line, ""]


def _render_table(rows: list[tuple[str, ...]], alignments: tuple[str, ...]) -> list[str]:
    if not rows:
        return []
    column_count = len(rows[0])
    if any(len(row) != column_count for row in rows):
        raise ValueError("All table rows must contain the same number of columns")
    if len(alignments) != column_count:
        raise ValueError("Number of alignments must match table columns")
    widths = [max(len(row[index]) for row in rows) for index in range(column_count)]
    separator = "-+-".join("-" * width for width in widths)
    return [_format_row(rows[0], widths, alignments), separator, *(_format_row(row, widths, alignments) for row in rows[1:])]


def _format_row(row: tuple[str, ...], widths: list[int], alignments: tuple[str, ...]) -> str:
    cells: list[str] = []
    for value, width, alignment in zip(row, widths, alignments):
        cells.append(value.rjust(width) if alignment == "right" else value.center(width) if alignment == "center" else value.ljust(width))
    return " | ".join(cells)


def _percent(value: float | None) -> str:
    return "N/A" if value is None else f"{value:.1%}"


def _number(value: float | None) -> str:
    return "-" if value is None else f"{value:.2f}"


def _integer(value: int | None) -> str:
    return "-" if value is None else str(value)

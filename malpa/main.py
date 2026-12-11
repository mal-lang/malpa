from __future__ import annotations

import argparse
import logging
import os
import pprint
from pathlib import Path

from .config import environment_path
from .logging_config import configure_logging

logger = logging.getLogger(__name__)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Run MAL attack simulations, persist the graphs in Neo4j, "
            "and analyze configurable patterns."
        )
    )
    parser.add_argument(
        "--language",
        type=Path,
        default=environment_path("MALPA_LANGUAGE"),
        help="Path to the MAL language file (.mal). Can also be supplied with MALPA_LANGUAGE.",
    )
    parser.add_argument(
        "--model",
        type=Path,
        default=environment_path("MALPA_MODEL"),
        help="Path to the MAL model JSON file. Can also be supplied with MALPA_MODEL.",
    )
    parser.add_argument(
        "--patterns",
        type=Path,
        default=environment_path("MALPA_PATTERNS"),
        help="Path to the pattern definitions JSON file. Can also be supplied with MALPA_PATTERNS.",
    )
    parser.add_argument(
        "--list-patterns",
        action="store_true",
        help="List available pattern IDs, scopes, and mitigation availability, then exit.",
    )
    parser.add_argument(
        "--mitigate-pattern",
        action="append",
        default=[],
        metavar="PATTERN_ID",
        help=(
            "Apply the mitigation for a selected pattern if that pattern is found. "
            "Repeat the option to select multiple patterns."
        ),
    )
    parser.add_argument(
        "--apply-mitigations",
        action="store_true",
        help=(
            "Apply all available mitigations. Kept for backwards compatibility; "
            "--mitigate-pattern is preferred when selecting specific mitigations."
        ),
    )
    parser.add_argument(
        "--simulations",
        type=int,
        default=50,
        help="Number of simulations to run (default: 50).",
    )
    parser.add_argument(
        "--keep-database",
        action="store_true",
        help="Keep existing Neo4j data before ingesting the model.",
    )
    parser.add_argument(
        "--log-dir",
        type=Path,
        default=Path(os.environ.get("MALPA_LOG_DIR", "logs")).expanduser(),
        help="Directory for detailed run logs (default: logs or MALPA_LOG_DIR).",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="Write an experiment report as plain text, or JSON when the path ends in .json.",
    )
    parser.add_argument(
        "--compare-report",
        type=Path,
        default=None,
        help="Compare simulation positive-match rates with a previous JSON report.",
    )
    return parser.parse_args()


def validate_input_file(path: Path | None, description: str) -> Path:
    if path is None:
        raise ValueError(f"{description} was not provided")

    resolved = path.expanduser().resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"{description} does not exist: {resolved}")
    if not resolved.is_file():
        raise ValueError(f"{description} is not a file: {resolved}")
    return resolved


def resolve_selected_mitigations(
    patterns: dict[str, object],
    *,
    selected_ids: list[str],
    apply_all: bool,
) -> frozenset[str]:
    if apply_all and selected_ids:
        raise ValueError("Use either --apply-mitigations or --mitigate-pattern, not both")

    if apply_all:
        return frozenset(
            pattern_id
            for pattern_id, pattern in patterns.items()
            if getattr(pattern, "mitigation") is not None
        )

    unknown = sorted(set(selected_ids) - patterns.keys())
    if unknown:
        raise ValueError(
            "Unknown pattern ID(s): " + ", ".join(unknown)
        )

    return frozenset(selected_ids)


def main() -> None:
    args = parse_args()

    if args.simulations <= 0:
        raise SystemExit("--simulations must be greater than zero")

    patterns_path = validate_input_file(args.patterns, "patterns JSON file")

    from .patterns import load_patterns, list_patterns

    patterns = load_patterns(patterns_path)

    if args.list_patterns:
        print(list_patterns(patterns))
        return

    language_path = validate_input_file(args.language, "MAL language file")
    model_path = validate_input_file(args.model, "MAL model JSON file")

    try:
        selected_mitigations = resolve_selected_mitigations(
            patterns,
            selected_ids=args.mitigate_pattern,
            apply_all=args.apply_mitigations,
        )
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc

    logfile = configure_logging(args.log_dir)
    logger.info("Starting MALPA simulation")
    logger.info("Language: %s", language_path)
    logger.info("Model: %s", model_path)
    logger.info("Patterns: %s", patterns_path)
    logger.info("Detailed log: %s", logfile.resolve())
    logger.debug("CLI arguments: %s", vars(args))

    if selected_mitigations:
        logger.info(
            "Selected mitigation patterns: %s",
            ", ".join(sorted(selected_mitigations)),
        )
    else:
        logger.info("No mitigations selected")

    from .config import Neo4jSettings
    from .mal_runtime import MalRuntime
    from .neo4j_repository import Neo4jRepository
    from .patterns import PatternScope, patterns_for_scope
    from .reporting import build_report, load_report, write_report
    from .simulation_service import SimulationConfig, SimulationService

    settings = Neo4jSettings.from_env()
    logger.info("Connecting to Neo4j at %s (database=%s)", settings.uri, settings.database)
    repository = Neo4jRepository(settings)

    runtime = MalRuntime.from_files(language_path, model_path)
    logger.info("Loaded MAL model from %s", model_path)

    repository.ingest_model(runtime.model, delete=not args.keep_database)
    logger.info("Asset model ingested into Neo4j")

    asset_pattern_count = len(patterns_for_scope(patterns, PatternScope.ASSET))
    simulation_pattern_count = len(patterns_for_scope(patterns, PatternScope.SIMULATION))
    logger.info(
        "Loaded %d pattern definitions (%d asset-level, %d simulation-level)",
        len(patterns),
        asset_pattern_count,
        simulation_pattern_count,
    )

    service = SimulationService(repository)
    asset_results, asset_mitigations = service.analyze_asset_phase(
        patterns,
        selected_mitigations=selected_mitigations,
    )

    logger.info(
        "Starting attack-graph generation and %d simulations",
        args.simulations,
    )

    attack_graph = runtime.build_attack_graph()
    repository.ingest_attack_graph(attack_graph)
    logger.info("Attack graph generated and ingested")

    metrics = service.run(
        attack_graph,
        patterns,
        SimulationConfig(
            number_of_simulations=args.simulations,
            selected_mitigations=selected_mitigations,
        ),
    )

    logger.info("All simulations completed")
    logger.info(
        "Asset-level patterns found: %s",
        sorted(pattern_id for pattern_id, result in asset_results.items() if result.found),
    )
    if selected_mitigations:
        logger.info("Asset-level mitigations applied: %s", asset_mitigations)
    logger.info("Simulation-level positive matches: %s", metrics.positive_match_count)
    logger.info("Simulation-level negative matches: %s", metrics.negative_match_count)
    logger.info("Simulation-level incomplete matches: %s", metrics.incomplete_match_count)
    logger.info("Simulation-level no match: %s", metrics.no_match_count)
    logger.info("Simulation-level match thresholds: %s", metrics.match_thresholds)
    logger.info("Simulation-level decisive rates: %s", metrics.decisive_rates)
    if selected_mitigations:
        logger.info("Simulation-level mitigations applied: %s", metrics.simulation_mitigation_count)

    logger.debug(
        "Asset-level pattern results:\n%s",
        pprint.pformat(asset_results),
    )
    logger.debug(
        "Asset-level mitigations:\n%s",
        pprint.pformat(asset_mitigations),
    )
    logger.debug(
        "Simulation-level positive counts:\n%s",
        pprint.pformat(metrics.positive_match_count),
    )
    logger.debug(
        "Simulation-level negative counts:\n%s",
        pprint.pformat(metrics.negative_match_count),
    )
    logger.debug(
        "Simulation-level incomplete counts:\n%s",
        pprint.pformat(metrics.incomplete_match_count),
    )
    logger.debug(
        "Simulation-level not-reached counts:\n%s",
        pprint.pformat(metrics.no_match_count),
    )
    logger.debug(
        "Simulation-level mitigations:\n%s",
        pprint.pformat(metrics.simulation_mitigation_count),
    )
    logger.debug("Simulation-level thresholds:\n%s", pprint.pformat(metrics.match_thresholds))
    logger.debug("Simulation-level decisive rates:\n%s", pprint.pformat(metrics.decisive_rates))
    logger.debug("Simulation-level path lengths:\n%s", pprint.pformat(metrics.path_lengths))

    if args.report:
        baseline_report = None
        if args.compare_report:
            try:
                baseline_report = load_report(args.compare_report)
            except (OSError, ValueError, KeyError, TypeError) as exc:
                raise SystemExit(f"Could not load comparison report: {exc}") from exc

        report = build_report(
            patterns=patterns,
            asset_results=asset_results,
            asset_mitigation_counts=asset_mitigations,
            simulation_metrics=metrics,
            selected_mitigations=selected_mitigations,
            baseline_report=baseline_report,
        )
        report_path = write_report(report, args.report)
        logger.info("Experiment report written to %s", report_path)

    logger.info("Run finished successfully")
    logger.info("Detailed log written to %s", logfile.resolve())


if __name__ == "__main__":
    main()

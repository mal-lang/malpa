from __future__ import annotations

import logging
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Mapping

from .metrics import SimulationMetrics
from .neo4j_repository import Neo4jRepository
from .patterns import (
    PatternAnalysisResult,
    PatternDefinition,
    PatternScope,
    PatternStatus,
    patterns_for_scope,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class SimulationConfig:
    number_of_simulations: int = 50
    selected_mitigations: frozenset[str] = frozenset()
    entry_points: frozenset[str] = frozenset({"LoggingServer:access"})
    goals: frozenset[str] = frozenset({"FirewallAdminApp:access"})


class SimulationService:
    def __init__(self, repository: Neo4jRepository) -> None:
        self.repository = repository
        from .patterns import PatternAnalyzer
        self.pattern_analyzer = PatternAnalyzer(repository)

    def analyze_asset_phase(
        self,
        patterns: Mapping[str, PatternDefinition],
        *,
        selected_mitigations: frozenset[str],
    ) -> tuple[dict[str, PatternAnalysisResult], dict[str, int]]:
        asset_patterns = patterns_for_scope(patterns, PatternScope.ASSET)
        logger.info("========== ASSET-LEVEL PATTERN PHASE ==========")
        asset_results = self.pattern_analyzer.analyze_asset_patterns(asset_patterns)
        matched_pattern_ids = {
            pattern_id
            for pattern_id, result in asset_results.items()
            if result.status is PatternStatus.POSITIVE
        }
        asset_mitigations = self.pattern_analyzer.apply_asset_mitigations(
            asset_patterns,
            selected_pattern_ids=set(selected_mitigations),
            matched_pattern_ids=matched_pattern_ids,
        )
        logger.info("========== END ASSET-LEVEL PATTERN PHASE ==========")
        return asset_results, asset_mitigations

    def run(
        self,
        attack_graph: Any,
        patterns: Mapping[str, PatternDefinition],
        config: SimulationConfig,
    ) -> SimulationMetrics:
        from malsim import AttackerSettings, MalSimulator, run_simulation
        from malsim.policies import RandomAgent

        simulation_patterns = patterns_for_scope(patterns, PatternScope.SIMULATION)
        attacker_settings = [
            AttackerSettings(
                "MyAttacker",
                entry_points=set(config.entry_points),
                goals=set(config.goals),
                policy=RandomAgent,
            )
        ]

        positive_counts: defaultdict[str, int] = defaultdict(int)
        negative_counts: defaultdict[str, int] = defaultdict(int)
        incomplete_counts: defaultdict[str, int] = defaultdict(int)
        no_match_counts: defaultdict[str, int] = defaultdict(int)
        mitigation_counts: defaultdict[str, int] = defaultdict(int)
        path_lengths: defaultdict[str, list[int]] = defaultdict(list)
        representative_matches: dict[str, Mapping[str, Any] | None] = {}

        for simulation_index in range(config.number_of_simulations):
            current_number = simulation_index + 1
            logger.info(
                "Running simulation %d/%d",
                current_number,
                config.number_of_simulations,
            )

            simulator = MalSimulator(attack_graph, agents=attacker_settings)
            simulation_data = run_simulation(simulator)
            logger.debug("Simulation %d data: %r", current_number, simulation_data)
            logger.debug(
                "Simulation %d recording: %r",
                current_number,
                simulator.recording,
            )

            self.repository.ingest_simulation(
                simulation_data,
                simulation_index,
                delete=False,
            )

            results = self.pattern_analyzer.analyze_simulation_patterns(
                simulation_patterns,
                simulation_index=current_number,
                total_simulations=config.number_of_simulations,
            )
            self._accumulate_pattern_metrics(
                results,
                positive_counts,
                negative_counts,
                incomplete_counts,
                no_match_counts,
                path_lengths,
                representative_matches,
            )

            matched_pattern_ids = {
                pattern_id
                for pattern_id, result in results.items()
                if result.status is PatternStatus.POSITIVE
            }
            mitigation_result = self.pattern_analyzer.apply_simulation_mitigations(
                simulation_patterns,
                selected_pattern_ids=set(config.selected_mitigations),
                matched_pattern_ids=matched_pattern_ids,
                simulation_index=current_number,
                total_simulations=config.number_of_simulations,
            )
            for pattern_id, count in mitigation_result.items():
                mitigation_counts[pattern_id] += count

        return SimulationMetrics(
            simulations=config.number_of_simulations,
            positive_match_count=dict(positive_counts),
            negative_match_count=dict(negative_counts),
            incomplete_match_count=dict(incomplete_counts),
            no_match_count=dict(no_match_counts),
            simulation_mitigation_count=dict(mitigation_counts),
            path_lengths=dict(path_lengths),
            representative_matches=representative_matches,
        )

    @staticmethod
    def _accumulate_pattern_metrics(
        results: Mapping[str, PatternAnalysisResult],
        positive_counts: defaultdict[str, int],
        negative_counts: defaultdict[str, int],
        incomplete_counts: defaultdict[str, int],
        no_match_counts: defaultdict[str, int],
        path_lengths: defaultdict[str, list[int]],
        representative_matches: dict[str, Mapping[str, Any] | None],
    ) -> None:
        for pattern_id, result in results.items():
            representative_matches.setdefault(
                pattern_id,
                result.representative_match,
            )
            if result.status is PatternStatus.POSITIVE:
                positive_counts[pattern_id] += 1
                path_lengths[pattern_id].extend(result.path_lengths)
            elif result.status is PatternStatus.NEGATIVE:
                negative_counts[pattern_id] += 1
            elif result.status is PatternStatus.INCOMPLETE:
                incomplete_counts[pattern_id] += 1
            else:
                no_match_counts[pattern_id] += 1

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping


@dataclass(frozen=True, slots=True)
class SimulationMetrics:
    simulations: int
    positive_match_count: dict[str, int]
    negative_match_count: dict[str, int]
    incomplete_match_count: dict[str, int]
    no_match_count: dict[str, int]
    simulation_mitigation_count: dict[str, int]
    path_lengths: dict[str, list[int]]
    representative_matches: dict[str, Mapping[str, Any] | None]

    @property
    def simulation_count(self) -> dict[str, int]:
        return self.positive_match_count

    @property
    def occurrence_rates(self) -> dict[str, float]:
        if self.simulations == 0:
            return {}
        return {
            key: count / self.simulations
            for key, count in self.positive_match_count.items()
        }

    @property
    def match_thresholds(self) -> dict[str, float | None]:
        thresholds: dict[str, float | None] = {}
        for pattern_id in set(self.positive_match_count) | set(self.negative_match_count):
            positive = self.positive_match_count.get(pattern_id, 0)
            negative = self.negative_match_count.get(pattern_id, 0)
            decisive = positive + negative
            thresholds[pattern_id] = positive / decisive if decisive else None
        return thresholds

    @property
    def decisive_match_counts(self) -> dict[str, int]:
        keys = set(self.positive_match_count) | set(self.negative_match_count)
        return {
            key: self.positive_match_count.get(key, 0)
            + self.negative_match_count.get(key, 0)
            for key in keys
        }

    @property
    def decisive_rates(self) -> dict[str, float]:
        if self.simulations == 0:
            return {}
        return {
            key: count / self.simulations
            for key, count in self.decisive_match_counts.items()
        }

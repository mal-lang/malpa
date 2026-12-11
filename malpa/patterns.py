from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any, Mapping, Sequence

logger = logging.getLogger(__name__)

if TYPE_CHECKING:
    from .neo4j_repository import Neo4jRepository


class PatternScope(str, Enum):
    ASSET = "asset"
    SIMULATION = "simulation"


class PatternStatus(str, Enum):
    POSITIVE = "POSITIVE"
    NEGATIVE = "NEGATIVE"
    INCOMPLETE = "INCOMPLETE"
    NO_MATCH = "NO_MATCH"


@dataclass(frozen=True, slots=True)
class PatternDefinition:
    pattern_id: str
    description: str
    scope: PatternScope
    bad_pattern: str
    incomplete_aliases: tuple[str, ...]
    mitigation: str | None


@dataclass(frozen=True, slots=True)
class PatternAnalysisResult:
    pattern_id: str
    status: PatternStatus
    full_match_count: int
    incomplete: bool
    representative_match: Mapping[str, Any] | None
    path_lengths: tuple[int, ...] = ()
    affected_assets: int = 0

    @property
    def found(self) -> bool:
        return self.status is PatternStatus.POSITIVE

    @property
    def pattern_status(self) -> PatternStatus:
        return self.status


class PatternAnalyzer:
    """Execute patterns and selected mitigations against Neo4j."""

    def __init__(self, repository: "Neo4jRepository") -> None:
        self.repository = repository

    def analyze_asset_patterns(
        self,
        patterns: Mapping[str, PatternDefinition],
    ) -> dict[str, PatternAnalysisResult]:
        return self._analyze(
            patterns_for_scope(patterns, PatternScope.ASSET),
            phase_label="ASSET-LEVEL",
            node_property="name",
        )

    def analyze_simulation_patterns(
        self,
        patterns: Mapping[str, PatternDefinition],
        *,
        simulation_index: int,
        total_simulations: int,
    ) -> dict[str, PatternAnalysisResult]:
        return self._analyze(
            patterns_for_scope(patterns, PatternScope.SIMULATION),
            phase_label=(
                f"SIMULATION-LEVEL [simulation {simulation_index}/{total_simulations}]"
            ),
            node_property="fullname",
        )

    def apply_asset_mitigations(
        self,
        patterns: Mapping[str, PatternDefinition],
        *,
        selected_pattern_ids: set[str],
        matched_pattern_ids: set[str],
    ) -> dict[str, int]:
        return self._apply_mitigations(
            patterns_for_scope(patterns, PatternScope.ASSET),
            selected_pattern_ids=selected_pattern_ids,
            matched_pattern_ids=matched_pattern_ids,
            phase_label="ASSET-LEVEL",
            node_property="name",
        )

    def apply_simulation_mitigations(
        self,
        patterns: Mapping[str, PatternDefinition],
        *,
        selected_pattern_ids: set[str],
        matched_pattern_ids: set[str],
        simulation_index: int,
        total_simulations: int,
    ) -> dict[str, int]:
        return self._apply_mitigations(
            patterns_for_scope(patterns, PatternScope.SIMULATION),
            selected_pattern_ids=selected_pattern_ids,
            matched_pattern_ids=matched_pattern_ids,
            phase_label=(
                f"SIMULATION-LEVEL [simulation {simulation_index}/{total_simulations}]"
            ),
            node_property="fullname",
        )

    def get_reachability_graph(
        self,
        starting_nodes: Sequence[str],
        target: str,
    ) -> list[dict[str, Any]]:
        query = """
            MATCH (target {nodeid: $target})
            MATCH (source)
            WHERE source.nodeid IN $starting_nodes
            MATCH p = (source)-[*]->(target)
            UNWIND nodes(p) AS n
            SET n.is_reachable = true
            RETURN DISTINCT n
        """
        return self.repository.run_cypher(
            query,
            parameters={
                "target": target,
                "starting_nodes": list(starting_nodes),
            },
        )

    def _analyze(
        self,
        patterns: Mapping[str, PatternDefinition],
        *,
        phase_label: str,
        node_property: str,
    ) -> dict[str, PatternAnalysisResult]:
        results: dict[str, PatternAnalysisResult] = {}

        if not patterns:
            logger.info("%s pattern analysis: no patterns configured", phase_label)
            return results

        logger.info("========== %s PATTERN ANALYSIS =========", phase_label)
        logger.info("%s: evaluating %d pattern(s)", phase_label, len(patterns))

        for pattern_id, pattern in patterns.items():
            logger.info("%s: running pattern '%s'", phase_label, pattern_id)
            logger.debug(
                "%s: full query for %s: %s",
                phase_label,
                pattern_id,
                pattern.bad_pattern,
            )

            full_rows = self.repository.run_cypher(pattern.bad_pattern)
            if full_rows:
                result = PatternAnalysisResult(
                    pattern_id=pattern_id,
                    status=PatternStatus.POSITIVE,
                    full_match_count=len(full_rows),
                    incomplete=False,
                    representative_match=full_rows[0],
                    path_lengths=tuple(
                        length
                        for row in full_rows
                        for length in [_first_path_length(row)]
                        if length is not None
                    ),
                    affected_assets=_affected_asset_count(full_rows),
                )
                results[pattern_id] = result
                logger.info(
                    "%s pattern '%s': POSITIVE (%d result(s))",
                    phase_label,
                    pattern_id,
                    result.full_match_count,
                )
                _log_representative_paths(full_rows[0], node_property)
                continue

            incomplete_state = self._find_incomplete_state(pattern)
            if incomplete_state.all_present:
                status = PatternStatus.NEGATIVE
            elif incomplete_state.any_present:
                status = PatternStatus.INCOMPLETE
            else:
                status = PatternStatus.NO_MATCH

            results[pattern_id] = PatternAnalysisResult(
                pattern_id=pattern_id,
                status=status,
                full_match_count=0,
                incomplete=incomplete_state.any_present,
                representative_match=incomplete_state.representative_match,
            )
            logger.info(
                "%s pattern '%s': %s",
                phase_label,
                pattern_id,
                status.value,
            )
            if incomplete_state.representative_match:
                _log_representative_paths(
                    incomplete_state.representative_match,
                    node_property,
                )

        logger.info("========== END %s PATTERN ANALYSIS =========", phase_label)
        return results

    def _find_incomplete_state(
        self,
        pattern: PatternDefinition,
    ) -> _IncompleteState:
        if not pattern.incomplete_aliases:
            return _IncompleteState(
                any_present=False,
                all_present=False,
                representative_match=None,
            )

        queries_by_alias = dict(build_incomplete_queries(pattern.bad_pattern))
        found_aliases: list[str] = []
        representative: Mapping[str, Any] | None = None

        for alias in pattern.incomplete_aliases:
            query = queries_by_alias[alias]
            logger.debug(
                "Incomplete checkpoint query for %s (%s): %s",
                pattern.pattern_id,
                alias,
                query,
            )
            rows = self.repository.run_cypher(query)
            if rows:
                found_aliases.append(alias)
                if representative is None:
                    representative = rows[0]

        return _IncompleteState(
            any_present=bool(found_aliases),
            all_present=len(found_aliases) == len(pattern.incomplete_aliases),
            representative_match=representative,
        )

    def _apply_mitigations(
        self,
        patterns: Mapping[str, PatternDefinition],
        *,
        selected_pattern_ids: set[str],
        matched_pattern_ids: set[str],
        phase_label: str,
        node_property: str,
    ) -> dict[str, int]:
        result: dict[str, int] = {}
        if not selected_pattern_ids:
            logger.info("%s mitigation phase: no patterns selected", phase_label)
            return result

        logger.info("========== %s MITIGATION PHASE =========", phase_label)

        for pattern_id, pattern in patterns.items():
            if pattern_id not in selected_pattern_ids:
                continue
            if pattern_id not in matched_pattern_ids:
                logger.info(
                    "%s mitigation skipped for '%s': pattern was not positively matched",
                    phase_label,
                    pattern_id,
                )
                continue
            if pattern.mitigation is None:
                logger.warning(
                    "%s mitigation skipped for '%s': no mitigation is defined",
                    phase_label,
                    pattern_id,
                )
                continue

            rows = self.repository.run_cypher(pattern.mitigation)
            result[pattern_id] = len(rows)
            logger.info(
                "%s MITIGATION EXECUTED: %s",
                phase_label,
                pattern_id,
            )
            logger.debug(
                "%s mitigation for '%s' returned %d row(s)",
                phase_label,
                pattern_id,
                len(rows),
            )
            for row in rows:
                _log_representative_paths(
                    row,
                    node_property,
                    level=logging.DEBUG,
                )

        logger.info("========== END %s MITIGATION PHASE =========", phase_label)
        return result


@dataclass(frozen=True, slots=True)
class _IncompleteState:
    any_present: bool
    all_present: bool
    representative_match: Mapping[str, Any] | None


def load_patterns(filename: str | Path) -> dict[str, PatternDefinition]:
    path = Path(filename).expanduser()
    with path.open("r", encoding="utf-8") as file:
        raw_patterns = json.load(file)

    if not isinstance(raw_patterns, dict):
        raise ValueError(f"Pattern file {path} must contain a JSON object")

    result: dict[str, PatternDefinition] = {}
    for pattern_id, attributes in raw_patterns.items():
        if not isinstance(attributes, dict):
            raise ValueError(f"Pattern {pattern_id!r} must be a JSON object")

        bad_pattern_parts = _require_string_list(attributes, "badPattern", pattern_id)
        mitigation_parts = _optional_string_list(attributes, "mitigation", pattern_id)
        scope_value = _require_string(attributes, "scope", pattern_id).lower()

        try:
            scope = PatternScope(scope_value)
        except ValueError as exc:
            raise ValueError(
                f"Pattern {pattern_id!r} has invalid scope {scope_value!r}; "
                "expected 'asset' or 'simulation'"
            ) from exc

        if not bad_pattern_parts:
            raise ValueError(f"Pattern {pattern_id!r} has an empty badPattern")

        bad_pattern = "\n".join(bad_pattern_parts)
        incomplete_aliases = (
            extract_incomplete_aliases(bad_pattern)
            if scope is PatternScope.SIMULATION
            else ()
        )

        result[str(pattern_id)] = PatternDefinition(
            pattern_id=str(pattern_id),
            description=_require_string(attributes, "description", pattern_id),
            scope=scope,
            bad_pattern=bad_pattern,
            incomplete_aliases=incomplete_aliases,
            mitigation=(
                " ".join(bad_pattern_parts[:-1] + mitigation_parts)
                if mitigation_parts and len(bad_pattern_parts) > 1
                else (" ".join(mitigation_parts) if mitigation_parts else None)
            ),
        )

    return result


def extract_incomplete_aliases(bad_pattern: str) -> tuple[str, ...]:
    """Infer incomplete checkpoints from MATCH aliases named ``p2p*``."""

    aliases = re.findall(
        r"\bMATCH\s+(p2p[A-Za-z0-9_]*)\s*=",
        bad_pattern,
        flags=re.IGNORECASE,
    )
    return tuple(dict.fromkeys(aliases))


def build_incomplete_queries(bad_pattern: str) -> list[tuple[str, str]]:
    """Build one existence query for each inferred ``p2p*`` alias.

    The generated query contains all clauses needed to bind that checkpoint,
    but excludes the full ``p2`` traversal and any later clauses.
    """

    aliases = extract_incomplete_aliases(bad_pattern)
    if not aliases:
        return []

    blocks = _split_cypher_blocks(bad_pattern.splitlines())
    alias_indices: dict[str, int] = {}
    first_full_path_index: int | None = None

    for index, block in enumerate(blocks):
        if not block:
            continue
        first_line = block[0]
        match = re.match(
            r"^MATCH\s+(p2[A-Za-z0-9_]*)\s*=",
            first_line,
            flags=re.IGNORECASE,
        )
        if not match:
            continue
        alias = match.group(1)
        if alias == "p2":
            first_full_path_index = index
            break
        if alias in aliases:
            alias_indices[alias] = index

    missing = [alias for alias in aliases if alias not in alias_indices]
    if missing:
        raise ValueError(
            "Could not locate incomplete alias declaration(s): "
            + ", ".join(missing)
        )

    if first_full_path_index is None:
        raise ValueError(
            "Simulation pattern declares p2p* checkpoints but no full p2 path"
        )

    first_incomplete_index = min(alias_indices.values())
    common_prefix = [
        line
        for block in blocks[:first_incomplete_index]
        for line in block
    ]

    queries: list[tuple[str, str]] = []
    for alias in aliases:
        alias_index = alias_indices[alias]
        query_lines = common_prefix + blocks[alias_index]
        query_lines.extend((f"RETURN {alias}", "LIMIT 1"))
        queries.append((alias, "\n".join(query_lines)))

    return queries


def _split_cypher_blocks(lines: Sequence[str]) -> list[list[str]]:
    blocks: list[list[str]] = []
    current: list[str] = []
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        if re.match(
            r"^(MATCH|OPTIONAL MATCH|WITH|UNWIND|CALL|RETURN|ORDER BY|LIMIT)\b",
            line,
            re.IGNORECASE,
        ):
            if current:
                blocks.append(current)
            current = [line]
        else:
            if not current:
                current = [line]
            else:
                current.append(line)
    if current:
        blocks.append(current)
    return blocks


def patterns_for_scope(
    patterns: Mapping[str, PatternDefinition],
    scope: PatternScope,
) -> dict[str, PatternDefinition]:
    return {
        pattern_id: pattern
        for pattern_id, pattern in patterns.items()
        if pattern.scope is scope
    }


def list_patterns(patterns: Mapping[str, PatternDefinition]) -> str:
    lines = ["Available patterns:", ""]
    for pattern_id, pattern in patterns.items():
        lines.extend(
            [
                f"  {pattern_id}",
                f"    scope: {pattern.scope.value}",
                f"    incomplete checkpoints: {', '.join(pattern.incomplete_aliases) if pattern.incomplete_aliases else 'no'}",
                f"    mitigation: {'yes' if pattern.mitigation else 'no'}",
                f"    description: {pattern.description}",
                "",
            ]
        )
    return "\n".join(lines).rstrip()


def _first_path_length(row: Mapping[str, Any]) -> int | None:
    for key in ("p2", "p1"):
        path = row.get(key)
        if path is None:
            continue
        try:
            return len(path.relationships)
        except (AttributeError, TypeError):
            return None
    return None


def _affected_asset_count(rows: Sequence[Mapping[str, Any]]) -> int:
    node_ids: set[str] = set()
    for row in rows:
        path = row.get("p1")
        if path is None:
            continue
        try:
            for node in path.nodes:
                node_ids.add(str(node.get("nodeid", node.get("name"))))
        except (AttributeError, TypeError):
            continue
    return len(node_ids)


def _log_representative_paths(
    row: Mapping[str, Any],
    node_property: str,
    *,
    level: int = logging.INFO,
) -> None:
    for key in ("p1", "p2"):
        path = row.get(key)
        if path is not None:
            logger.log(level, "  %s: %s", key, _format_path(path, node_property))


def _format_path(path: Any, node_property: str) -> str:
    nodes = list(path.nodes)
    relationships = list(path.relationships)
    if not nodes:
        return "<empty path>"

    parts: list[str] = []
    for node, relationship in zip(nodes, relationships):
        parts.extend((_node_display_name(node, node_property), type(relationship).__name__))
    parts.append(_node_display_name(nodes[-1], node_property))
    return " - ".join(parts).replace(" - hasChild - ", " -> ")


def _node_display_name(node: Any, preferred_property: str) -> str:
    value = node.get(preferred_property)
    if value is None:
        value = node.get("name")
    if value is None:
        value = node.get("nodeid")
    return str(value)


def _require_string(attributes: Mapping[str, Any], key: str, pattern_id: Any) -> str:
    value = attributes.get(key)
    if not isinstance(value, str):
        raise ValueError(f"Pattern {pattern_id!r} field {key!r} must be a string")
    return value


def _require_string_list(
    attributes: Mapping[str, Any],
    key: str,
    pattern_id: Any,
) -> list[str]:
    value = attributes.get(key)
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(
            f"Pattern {pattern_id!r} field {key!r} must be a list of strings"
        )
    return value


def _optional_string_list(
    attributes: Mapping[str, Any],
    key: str,
    pattern_id: Any,
) -> list[str]:
    value = attributes.get(key)
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(
            f"Pattern {pattern_id!r} field {key!r} must be a list of strings"
        )
    return value

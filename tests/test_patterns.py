from __future__ import annotations

import json
from pathlib import Path

import pytest

from malpa.patterns import PatternScope, load_patterns, patterns_for_scope


def test_load_patterns_normalizes_scope_and_fields(tmp_path: Path) -> None:
    pattern_file = tmp_path / "patterns.json"
    pattern_file.write_text(
        json.dumps(
            {
                "asset-pattern": {
                    "description": "Example asset pattern",
                    "scope": "asset",
                    "badPattern": ["MATCH (a)", "RETURN a"],
                    "mitigation": ["SET a.mitigated = true"],
                },
                "simulation-pattern": {
                    "description": "Example simulation pattern",
                    "scope": "simulation",
                    "badPattern": ["MATCH (a)", "RETURN a"],
                    "mitigation": ["SET a.mitigated = true"],
                },
            }
        ),
        encoding="utf-8",
    )

    patterns = load_patterns(pattern_file)

    assert patterns["asset-pattern"].scope is PatternScope.ASSET
    assert patterns["simulation-pattern"].scope is PatternScope.SIMULATION
    assert patterns["asset-pattern"].bad_pattern == "MATCH (a)\nRETURN a"
    assert patterns["asset-pattern"].mitigation == "MATCH (a) SET a.mitigated = true"

    assert set(patterns_for_scope(patterns, PatternScope.ASSET)) == {"asset-pattern"}
    assert set(patterns_for_scope(patterns, PatternScope.SIMULATION)) == {
        "simulation-pattern"
    }


def test_empty_mitigation_is_allowed(tmp_path: Path) -> None:
    pattern_file = tmp_path / "patterns.json"
    pattern_file.write_text(
        json.dumps(
            {
                "pattern": {
                    "description": "Pattern without mitigation",
                    "scope": "asset",
                    "badPattern": ["MATCH (a)", "RETURN a"],
                    "mitigation": [],
                }
            }
        ),
        encoding="utf-8",
    )

    patterns = load_patterns(pattern_file)

    assert patterns["pattern"].mitigation is None


def test_missing_mitigation_is_allowed(tmp_path: Path) -> None:
    pattern_file = tmp_path / "patterns.json"
    pattern_file.write_text(
        json.dumps(
            {
                "pattern": {
                    "description": "Pattern without mitigation",
                    "scope": "asset",
                    "badPattern": ["MATCH (a)", "RETURN a"],
                }
            }
        ),
        encoding="utf-8",
    )

    patterns = load_patterns(pattern_file)

    assert patterns["pattern"].mitigation is None


def test_load_patterns_rejects_missing_scope(tmp_path: Path) -> None:
    pattern_file = tmp_path / "patterns.json"
    pattern_file.write_text(
        json.dumps(
            {
                "pattern-1": {
                    "description": "invalid",
                    "badPattern": ["MATCH (a)", "RETURN a"],
                    "mitigation": ["SET a.mitigated = true"],
                }
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="scope"):
        load_patterns(pattern_file)


def test_load_patterns_rejects_old_attack_graph_field_without_scope(tmp_path: Path) -> None:
    pattern_file = tmp_path / "patterns.json"
    pattern_file.write_text(
        json.dumps(
            {
                "pattern-1": {
                    "description": "invalid old format",
                    "badPattern": ["MATCH (a)", "RETURN a"],
                    "badAtkGraphPattern": ["MATCH (x)", "RETURN x"],
                    "mitigation": ["SET a.mitigated = true"],
                }
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="scope"):
        load_patterns(pattern_file)


def test_load_patterns_rejects_invalid_scope(tmp_path: Path) -> None:
    pattern_file = tmp_path / "patterns.json"
    pattern_file.write_text(
        json.dumps(
            {
                "pattern-1": {
                    "description": "invalid",
                    "scope": "graph",
                    "badPattern": ["MATCH (a)", "RETURN a"],
                    "mitigation": ["SET a.mitigated = true"],
                }
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="asset.*simulation"):
        load_patterns(pattern_file)

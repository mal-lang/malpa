from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from malpa.main import parse_args, resolve_selected_mitigations, validate_input_file
from malpa.patterns import load_patterns


def test_validate_input_file_expands_user_home(tmp_path: Path) -> None:
    file_path = tmp_path / "input.json"
    file_path.write_text("{}", encoding="utf-8")

    assert validate_input_file(file_path, "model") == file_path.resolve()


def test_validate_input_file_rejects_missing_file(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        validate_input_file(tmp_path / "missing.json", "model")


def test_cli_accepts_explicit_input_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "malpa",
            "--language", "~/language.mal",
            "--model", "~/model.json",
            "--patterns", "~/patterns.json",
            "--simulations", "3",
            "--mitigate-pattern", "one",
            "--mitigate-pattern", "two",
            "--keep-database",
        ],
    )

    args = parse_args()

    assert args.language == Path("~/language.mal")
    assert args.model == Path("~/model.json")
    assert args.patterns == Path("~/patterns.json")
    assert args.simulations == 3
    assert args.mitigate_pattern == ["one", "two"]
    assert args.keep_database is True


def test_cli_can_take_input_paths_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MALPA_LANGUAGE", "/tmp/language.mal")
    monkeypatch.setenv("MALPA_MODEL", "/tmp/model.json")
    monkeypatch.setenv("MALPA_PATTERNS", "/tmp/patterns.json")
    monkeypatch.setattr(sys, "argv", ["malpa"])

    args = parse_args()

    assert args.language == Path("/tmp/language.mal")
    assert args.model == Path("/tmp/model.json")
    assert args.patterns == Path("/tmp/patterns.json")


def test_resolve_selected_mitigations_accepts_specific_patterns(tmp_path: Path) -> None:
    path = tmp_path / "patterns.json"
    path.write_text(
        json.dumps(
            {
                "a": {
                    "description": "A",
                    "scope": "asset",
                    "badPattern": ["MATCH (a)", "RETURN a"],
                    "mitigation": ["SET a.x = true"],
                },
                "b": {
                    "description": "B",
                    "scope": "simulation",
                    "badPattern": ["MATCH (b)", "RETURN b"],
                    "mitigation": [],
                },
            }
        ),
        encoding="utf-8",
    )
    patterns = load_patterns(path)

    assert resolve_selected_mitigations(
        patterns,
        selected_ids=["a", "a"],
        apply_all=False,
    ) == frozenset({"a"})


def test_resolve_selected_mitigations_rejects_unknown_pattern() -> None:
    patterns = {}

    with pytest.raises(ValueError, match="Unknown pattern"):
        resolve_selected_mitigations(
            patterns,
            selected_ids=["does-not-exist"],
            apply_all=False,
        )


def test_resolve_selected_mitigations_rejects_mixed_modes() -> None:
    patterns = {}

    with pytest.raises(ValueError, match="either --apply-mitigations"):
        resolve_selected_mitigations(
            patterns,
            selected_ids=["a"],
            apply_all=True,
        )


def test_cli_accepts_report_path(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", ["malpa", "--report", "reports/run.md"])
    args = parse_args()
    assert args.report == Path("reports/run.md")


def test_cli_accepts_compare_report(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", ["malpa", "--compare-report", "reports/baseline.json"])
    args = parse_args()
    assert args.compare_report == Path("reports/baseline.json")

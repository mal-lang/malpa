from __future__ import annotations

from pathlib import Path

from maltoolbox.attackgraph import AttackGraph
from maltoolbox.language import LanguageGraph
from maltoolbox.model import Model


class MalRuntime:
    """Loads the MAL language/model and creates attack graphs."""

    def __init__(self, language: LanguageGraph, model: Model) -> None:
        self.language = language
        self.model = model

    @classmethod
    def from_files(cls, language_path: Path, model_path: Path) -> "MalRuntime":
        language = LanguageGraph.load_from_file(str(language_path))
        model_dict = _load_json(model_path)
        model = Model._from_dict(model_dict, language)
        return cls(language, model)

    def build_attack_graph(self) -> AttackGraph:
        return AttackGraph(self.language, self.model)


def _load_json(path: Path) -> dict:
    import json

    with path.open("r", encoding="utf-8") as file:
        return json.load(file)

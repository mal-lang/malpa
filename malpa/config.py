from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
EXAMPLES_DIR = PROJECT_ROOT / "examples"


@dataclass(frozen=True, slots=True)
class Neo4jSettings:
    """Connection settings for Neo4j.

    Passwords are intentionally read from the environment instead of being
    committed to source control or passed through normal CLI arguments.
    """

    uri: str = "bolt://localhost:7687"
    username: str = "neo4j"
    database: str = "neo4j"
    password: str = ""

    @classmethod
    def from_env(cls) -> "Neo4jSettings":
        password = os.environ.get("NEO4J_PASSWORD")
        if not password:
            raise RuntimeError(
                "NEO4J_PASSWORD is not set. Refusing to use a hard-coded database password."
            )

        return cls(
            uri=os.environ.get("NEO4J_URI", cls.uri),
            username=os.environ.get("NEO4J_USERNAME", cls.username),
            database=os.environ.get("NEO4J_DATABASE", cls.database),
            password=password,
        )


def environment_path(name: str) -> Path | None:
    """Return an optional path from an environment variable."""

    value = os.environ.get(name)
    if not value:
        return None
    return Path(value).expanduser()

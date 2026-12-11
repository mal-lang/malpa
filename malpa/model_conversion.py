from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterable


def neo4j_to_model(
    asset_rows: Iterable[dict[str, Any]],
    relationship_rows: Iterable[dict[str, Any]],
) -> dict[str, Any]:
    """Convert Neo4j asset nodes/relationships to MAL Toolbox model JSON.

    ``asset_rows`` and ``relationship_rows`` deliberately come from separate
    queries. This preserves isolated asset nodes that have no relationships.
    """

    model: dict[str, Any] = {
        "assets": {},
        "metadata": {
            "MAL-Toolbox Version": "2.9.0",
            "info": "Created by the mal-toolbox model python module.",
            "langID": "org.mal-lang.my-language",
            "langVersion": "1.0.0",
            "malVersion": "0.1.0-SNAPSHOT",
            "name": "my-model",
        },
    }

    node_map: dict[Any, str] = {}

    for model_id, row in enumerate(asset_rows):
        node = row["asset"]
        asset_id = str(model_id)
        node_map[node.identity] = asset_id

        labels = list(node.labels)
        if not labels:
            raise ValueError(f"Asset node {node.identity} has no Neo4j label")

        model["assets"][asset_id] = {
            "name": node["name"],
            "type": node.get("asset_type") or labels[0],
            "associated_assets": defaultdict(dict),
        }

    for row in relationship_rows:
        source = row["source"]
        target = row["target"]

        try:
            source_id = node_map[source.identity]
            target_id = node_map[target.identity]
        except KeyError as exc:
            raise ValueError(
                "Neo4j relationship references an asset node that was not returned "
                "by the asset-node query"
            ) from exc

        relationship_type = str(row["relationship_type"])
        model["assets"][source_id]["associated_assets"][relationship_type][target_id] = (
            target["name"]
        )

    for asset in model["assets"].values():
        asset["associated_assets"] = dict(asset["associated_assets"])

    return model

from __future__ import annotations

import logging
from typing import Any, Iterable, Mapping

from py2neo import Graph, Node, Relationship, Subgraph

from .config import Neo4jSettings
from .model_conversion import neo4j_to_model

logger = logging.getLogger(__name__)


class Neo4jRepository:
    """Persistence boundary for MAL models, attack graphs and simulations."""

    def __init__(self, settings: Neo4jSettings) -> None:
        self.settings = settings
        self.graph = Graph(
            uri=settings.uri,
            user=settings.username,
            password=settings.password,
            name=settings.database,
        )

    def clear_database(self) -> None:
        self.graph.delete_all()

    def clear_simulations(self) -> None:
        self.graph.run(
            "MATCH (n) WHERE n.graph_type = 'simulation' DETACH DELETE n"
        ).data()

    def ingest_model(self, model: Any, *, delete: bool = True) -> None:
        if delete:
            logger.debug("Clearing Neo4j database before model ingestion")
            self.clear_database()

        model_data = model.to_dict()
        nodes: dict[str, Node] = {}
        relationships: list[Relationship] = []

        for scad_id, attributes in model_data["assets"].items():
            name = str(attributes["name"])
            asset_type = str(attributes["type"])
            nodes[str(scad_id)] = Node(
                asset_type,
                nodeid=str(scad_id),
                name=name,
                asset_type=asset_type,
                graph_type="asset",
            )

        for scad_id, attributes in model_data["assets"].items():
            source_id = str(scad_id)
            for relationship_type, links in attributes["associated_assets"].items():
                for target_id in links:
                    relationships.append(
                        Relationship(
                            nodes[source_id],
                            relationship_type,
                            nodes[str(target_id)],
                        )
                    )

        logger.debug("Ingesting asset graph: %d nodes, %d relationships", len(nodes), len(relationships))
        self._create_subgraph(nodes.values(), relationships)

    def ingest_attack_graph(self, attack_graph: Any, *, delete: bool = False) -> None:
        if delete:
            self.graph.run(
                "MATCH (n) WHERE n.graph_type = 'attack' DETACH DELETE n"
            ).data()

        graph_data = attack_graph._to_dict()
        nodes: dict[str, Node] = {}
        relationships: list[Relationship] = []

        for attack_step_id, structure in graph_data["attack_steps"].items():
            node_id = str(attack_step_id)
            nodes[node_id] = Node(
                structure["asset"],
                nodeid=node_id,
                numid=structure["id"],
                name=structure["name"],
                lang_graph_name=structure["lang_graph_attack_step"],
                graph_type="attack",
            )

        for attack_step_id, structure in graph_data["attack_steps"].items():
            source_id = str(attack_step_id)
            for _child_id, child_name in structure["children"].items():
                child_id = str(child_name)
                if child_id not in nodes:
                    raise ValueError(
                        f"Attack graph references unknown child node {child_id!r}"
                    )
                relationships.append(
                    Relationship(nodes[source_id], "hasChild", nodes[child_id])
                )

        logger.debug("Ingesting attack graph: %d nodes, %d relationships", len(nodes), len(relationships))
        self._create_subgraph(nodes.values(), relationships)

    def ingest_simulation(
        self,
        simulation: dict[str, Iterable[Any]],
        sim_id: int,
        *,
        delete: bool = False,
    ) -> None:
        if delete:
            self.clear_simulations()

        nodes: dict[str, Node] = {}
        relationships: list[Relationship] = []

        for attacker, attack_steps in simulation.items():
            steps = list(attack_steps)

            for step_index, attack_step in enumerate(steps):
                node_id = str(attack_step.id)
                ttc_type, ttc_name, ttc_args = _ttc_fields(attack_step.ttc)

                nodes[node_id] = Node(
                    attack_step.model_asset.type,
                    fullname=attack_step.full_name,
                    atkname=attack_step.name,
                    asset_type=attack_step.model_asset.type,
                    asset_name=attack_step.model_asset.name,
                    nodeid=node_id,
                    numid=attack_step.id,
                    simulation_id=sim_id,
                    attacker=attacker,
                    step_index=step_index,
                    ttc_type=ttc_type,
                    ttc_name=ttc_name,
                    ttc_args=ttc_args,
                    full_ttc=_format_ttc(ttc_type, ttc_name, ttc_args),
                    graph_type="simulation",
                )

            for current, next_step in zip(steps, steps[1:]):
                relationships.append(
                    Relationship(
                        nodes[str(current.id)],
                        "hasChild",
                        nodes[str(next_step.id)],
                    )
                )

        logger.debug("Ingesting simulation %d: %d nodes, %d relationships", sim_id, len(nodes), len(relationships))
        self._create_subgraph(nodes.values(), relationships)

    def model_from_neo4j(self) -> dict[str, Any]:
        """Reconstruct a MAL Toolbox-style model from the asset graph.

        Asset nodes and relationships are fetched independently so isolated
        assets are preserved as well.
        """

        asset_rows = self.graph.run(
            """
            MATCH (a)
            WHERE a.graph_type = 'asset'
            RETURN a AS asset
            """
        ).data()

        relationship_rows = self.graph.run(
            """
            MATCH (source)-[r]->(target)
            WHERE source.graph_type = 'asset'
              AND target.graph_type = 'asset'
            RETURN source, target, type(r) AS relationship_type
            """
        ).data()

        return neo4j_to_model(asset_rows, relationship_rows)


    def run_cypher(
        self,
        query: str,
        *,
        parameters: Mapping[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Execute parameterized Cypher and return materialized rows."""

        return self.graph.run(query, **dict(parameters or {})).data()

    def _create_subgraph(
        self,
        nodes: Iterable[Node],
        relationships: Iterable[Relationship],
    ) -> None:
        node_list = list(nodes)
        relationship_list = list(relationships)
        logger.debug("Creating Neo4j transaction: %d nodes, %d relationships", len(node_list), len(relationship_list))
        subgraph = Subgraph(node_list, relationship_list)
        tx = self.graph.begin()
        try:
            tx.create(subgraph)
        except Exception:
            tx.rollback()
            raise
        else:
            tx.commit()


def _ttc_fields(ttc: dict[str, Any] | None) -> tuple[str, str, str]:
    if not ttc:
        return "", "", ""

    arguments = ttc.get("arguments") or []
    return (
        str(ttc.get("type", "")),
        str(ttc.get("name", "")),
        ",".join(map(str, arguments)),
    )


def _format_ttc(ttc_type: str, ttc_name: str, ttc_args: str) -> str:
    return ",".join((ttc_type, ttc_name, ttc_args))

from dataclasses import dataclass, field

from malpa.model_conversion import neo4j_to_model


@dataclass
class FakeNode:
    identity: int
    name: str
    asset_type: str
    labels: set[str] = field(default_factory=set)

    def __getitem__(self, key: str):
        return {"name": self.name, "asset_type": self.asset_type}[key]

    def get(self, key: str, default=None):
        return {"name": self.name, "asset_type": self.asset_type}.get(key, default)


def test_converter_preserves_isolated_assets_and_relationships() -> None:
    web = FakeNode(1, "WebApp", "Application", {"Application"})
    management = FakeNode(2, "ManagementNetwork", "Network", {"Network"})
    server = FakeNode(3, "WebServer", "Computer", {"Computer"})

    model = neo4j_to_model(
        [{"asset": web}, {"asset": management}, {"asset": server}],
        [
            {
                "source": web,
                "target": server,
                "relationship_type": "computer",
            }
        ],
    )

    assert len(model["assets"]) == 3
    assert model["assets"]["1"]["name"] == "ManagementNetwork"
    assert model["assets"]["0"]["associated_assets"] == {
        "computer": {"2": "WebServer"}
    }
    assert model["assets"]["1"]["associated_assets"] == {}

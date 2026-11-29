from pyvelo.client.models.configuration import FirewallData, QosData
from pyvelo.engine.json import Json
from pyvelo.engine.pairing import item_step
from pyvelo.engine.paths import AtStep, FieldStep, Path
from pyvelo.engine.places import Place, Scope, field_place, item_place, root_place
from pyvelo.engine.schema import Object, schema_of

QOS = schema_of(QosData)
FIREWALL = schema_of(FirewallData)
PROFILE_QOS = Scope(layer="profile", module="QOS")
EDGE_QOS = Scope(layer="edge", module="QOS")
PROFILE_FW = Scope(layer="profile", module="firewall")
EDGE_FW = Scope(layer="edge", module="firewall")


def _segment(*rules: dict[str, Json]) -> dict[str, Json]:
    return {
        "segment": {"segmentId": 0, "name": "Global Segment"},
        "rules": list(rules),
    }


def qos(*rules: dict[str, Json]) -> Json:
    return {"segments": [_segment(*rules)]}


def _rules_path() -> Path:
    segments = field_place(root_place(QOS), QOS.field("segments"))
    step = item_step(segments, [_segment()], 0, PROFILE_QOS)
    return Path((FieldStep("segments"), step, FieldStep("rules")))


RULES = _rules_path()


def rules_place() -> Place:
    segments = field_place(root_place(QOS), QOS.field("segments"))
    segment = item_place(segments, AtStep(0))
    assert isinstance(segment.node, Object)
    return field_place(segment, segment.node.field("rules"))


def rules_of(value: Json) -> list[Json]:
    assert isinstance(value, dict)
    segments = value["segments"]
    assert isinstance(segments, list)
    segment = segments[0]
    assert isinstance(segment, dict)
    rules = segment["rules"]
    assert isinstance(rules, list)
    return rules

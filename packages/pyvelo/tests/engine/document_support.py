from pyvelo.client.models.configuration import FirewallData, QosData
from pyvelo.engine.json import Json
from pyvelo.engine.pairing import item_step
from pyvelo.engine.paths import FieldStep, Path
from pyvelo.engine.places import Scope, field_place, root_place
from pyvelo.engine.schema import schema_of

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
